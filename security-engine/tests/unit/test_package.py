from importlib import import_module


def test_core_packages_are_importable():
    packages = [
        "security_engine.core.models",
        "security_engine.core.extraction",
        "security_engine.core.llm",
    ]

    for package in packages:
        assert import_module(package) is not None
