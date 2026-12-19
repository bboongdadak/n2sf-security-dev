"""Inspect and validate the university criteria catalog; no model or network required."""

import argparse
import json
from pathlib import Path

from security_engine.engines.classification.models import ClassificationPolicy
from security_engine.engines.classification.university_criteria import (
    load_criteria_catalog,
)

ENGINE = Path(__file__).resolve().parents[1]
POLICIES = ENGINE / "policies/classification"


def main() -> int:
    parser = argparse.ArgumentParser(description="Inspect university classification criteria")
    parser.add_argument("--version", choices=("0.3", "0.4"), default="0.4")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--asset", help="Asset criterion ID, e.g. SCH-03")
    group.add_argument("--general-category", help="General query category ID")
    group.add_argument("--list", action="store_true", help="List all criterion IDs and names")
    args = parser.parse_args()
    catalog_path = ENGINE / f"policies/criteria/university-asset-criteria-v{args.version}.json"
    catalog = load_criteria_catalog(catalog_path)
    suffix = "" if args.version == "0.3" else f"-v{args.version}"
    for profile, name in (("baseline", "baseline"), ("team_draft", "team-draft")):
        filename = f"university-scholarship-{name}{suffix}.json"
        catalog.validate_pilot_policy(
            ClassificationPolicy.model_validate_json((POLICIES / filename).read_bytes()),
            profile,
        )
    if args.asset:
        item = catalog.asset(args.asset)
        if item is None:
            parser.error("unknown asset ID")
        output = item.model_dump(mode="json")
        output["required_by_profile"] = {
            profile: {
                fact: catalog.facts[fact] for fact in catalog.required_for_asset(item, profile)
            }
            for profile in ("baseline", "team_draft")
        }
    elif args.general_category:
        item = catalog.general(args.general_category)
        if item is None:
            parser.error("unknown general category")
        output = item.model_dump(mode="json")
        output["required_facts"] = {
            fact: catalog.facts[fact] for fact in catalog.general_required_facts
        }
    elif args.list:
        output = [
            {
                "asset_id": a.asset_id,
                "name": a.name_ko,
                "baseline": a.baseline_grade,
                "team_draft": a.team_draft_grade,
                "binding": a.runtime.kind,
            }
            for a in catalog.assets
        ]
    else:
        output = {
            "catalog": catalog.catalog_id,
            "version": catalog.version,
            "original_assets": sum(a.origin == "team_original_30" for a in catalog.assets),
            "extension_proposals": sum(a.origin == "extension_proposal" for a in catalog.assets),
            "general_categories": len(catalog.general_categories),
            "bounded_runtime_grammars": sum(c.runtime_grammar for c in catalog.general_categories),
            "pilot_policy_bindings": sum(a.runtime.rule_id is not None for a in catalog.assets),
            "pilot_policy_rule_count": sum(
                binding.rule_id is not None
                for asset in catalog.assets
                for binding in asset.runtime_bindings
            ),
            "verified": "catalog structure and pilot policy mapping only",
        }
    print(json.dumps(output, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
