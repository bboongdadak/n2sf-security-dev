"use strict";

const byId = (id) => document.getElementById(id);
const form = byId("analyze-form");
const source = byId("source");
const modelSelect = byId("model");
const sourceError = byId("source-error");
const analyzeButton = byId("analyze");
const tabs = [...byId("result-tabs").querySelectorAll('[role="tab"]')];
const encoder = new TextEncoder();
const integer = new Intl.NumberFormat("ko-KR");
const DASH = "—";
const stageNames = new Map(Object.entries({
  rules: "규칙 탐지", chunking: "원문 분할", llm: "LLM 호출", evidence: "원문 근거",
  semantics: "의미 검증", entities: "개체 검증", normalization: "정규화", resolution: "개체 식별",
}));
const stageStatuses = new Map(Object.entries({completed: "완료", incomplete: "미완료", skipped: "생략"}));
const reasons = new Map(Object.entries({
  evidence_mismatch: "원문 근거 불일치",
  argument_mismatch: "논항 연결 검증 실패",
  direction_mismatch: "관계 방향 불일치",
  claim_state_mismatch: "극성 또는 주장 상태 불일치",
  unsupported_relation: "지원하지 않는 관계 유형",
  unsupported_attribute: "지원하지 않는 속성 유형",
  processing_limit: "처리 범위 초과",
  timeout: "Ollama 호출 시간 초과",
  analysis_failure: "분할 분석 실패",
  llm_candidate_missing: "LLM 후보 누락",
  rule_candidate_recovered: "검증 가능한 원문 근거로 후보 복구",
  unsupported_entity_type_or_value: "지원하지 않는 개체 유형 또는 값",
  unsupported_mention_boundary: "원문 개체 경계를 확인할 수 없음",
  missing_reference: "후보가 참조한 개체를 찾을 수 없음",
  reference_at_wrong_position: "후보가 참조한 개체의 위치 불일치",
  type_conflict: "같은 구간에 대해 개체 유형이 충돌함",
  unresolved_reference: "최종 주장의 논항을 연결할 수 없음",
  unresolved_alias: "별칭 연결에 필요한 근거 부족",
  unresolved_coreference: "지시 표현의 선행 개체를 하나로 확인할 수 없음",
  suspected_instruction: "데이터 안에 지시문으로 판정된 구간이 있음",
  claim_not_verified: "원문에 주장 단서가 있으나 확인할 수 없음",
  hard_boundary: "문장 중간에서 분할됨",
  call_limit: "모델 호출 수 한도로 이 구간을 처리하지 못함",
  observed_input_budget_overrun: "보고된 입력 토큰 수가 처리 한도를 넘음",
  llm_timeout: "Ollama 호출 시간 초과",
  llm_generation_incomplete: "모델이 출력을 끝까지 생성하지 못함",
  llm_processing_error: "Ollama 호출을 처리하지 못함",
  llm_invalid_envelope: "Ollama 응답 형식 검증 실패",
  llm_invalid_json: "모델이 반환한 JSON을 읽을 수 없음",
  llm_invalid_schema: "모델 응답의 구조 검증 실패",
  unprocessed: "처리하지 않은 분할",
  wrong_offset: "모델이 지정한 위치에서 인용문을 찾을 수 없음",
  missing_text: "모델의 인용문이 원문 구간에 존재하지 않음",
  ambiguous_text: "모델의 인용문에 대응하는 위치가 여러 곳임",
  cross_context_quote: "인용문이 검증할 수 있는 문맥 범위를 넘어감",
  quote_missing_component: "인용문에 주장 구성 요소가 빠져 있음",
  unsupported_value: "지원하는 형식으로 속성 값을 확인할 수 없음",
  unsupported_semantics: "원문이 후보의 의미를 확인하기에 충분하지 않음",
}));
const entityTypes = new Map(Object.entries({
  person: "사람", organization: "기관", department: "부서", project: "사업",
  information_system: "정보시스템", network: "네트워크", document: "문서",
  facility: "시설", identifier: "식별코드", schedule: "일정", device: "장치",
  amount: "금액", date: "날짜", ip_address: "IP 주소", number: "수치",
}));
const certaintyNames = new Map(Object.entries({certain: "확실", uncertain: "불확실", unknown: "판단 불가"}));
const errors = new Map(Object.entries({
  analysis_busy: "다른 분석이 실행 중입니다. 완료 후 다시 실행하세요.",
  analysis_timeout: "분석 시간이 초과되었습니다. 원문을 줄이거나 다른 모델로 다시 실행하세요.",
  analysis_error: "분석을 완료하는 중 서버 오류가 발생했습니다.",
  invalid_host: "서버가 제공한 루프백 주소에서 접속하세요.",
  invalid_model: "사용 가능한 Ollama 모델을 선택하세요.",
  invalid_origin: "요청 출처를 확인할 수 없습니다. 루프백 주소에서 페이지를 새로고침하세요.",
  invalid_text: "분석할 원문을 입력하세요.",
  request_timeout: "서버가 요청 본문을 읽는 중 시간 제한에 도달했습니다.",
  request_too_large: "요청이 허용 크기를 초과했습니다. 원문을 줄여 다시 실행하세요.",
  text_too_large: "원문이 허용 크기를 초과했습니다. 원문을 줄여 다시 실행하세요.",
  network_timeout: "분석 응답을 기다리는 시간이 초과되었습니다. 서버 상태를 확인한 뒤 다시 실행하세요.",
  network_error: "서버 연결이 끊겼거나 응답을 읽을 수 없습니다.",
}));

let config;
let busy = false;
let resultJson = "";
let evidenceView = null;
let jsonRenderFrame = 0;
let graphView = null;
const foldedJson = new Set();
const svgNamespace = "http://www.w3.org/2000/svg";
const nodeHeight = 70;

function element(tag, value, className) {
  const node = document.createElement(tag);
  if (value != null) node.textContent = String(value);
  if (className) node.className = className;
  return node;
}

function placeholder(message) {
  return element("p", message, "result-empty");
}

function replace(id, node) {
  byId(id).replaceChildren(node);
}

function table(headings, rows, empty) {
  if (!rows.length) return placeholder(empty);
  const container = element("div", null, "table-scroll");
  const grid = element("table");
  grid.setAttribute("role", "table");
  const header = grid.createTHead();
  header.setAttribute("role", "rowgroup");
  const headerRow = header.insertRow();
  headerRow.setAttribute("role", "row");
  for (const name of headings) {
    const heading = element("th", name);
    heading.scope = "col";
    heading.setAttribute("role", "columnheader");
    headerRow.append(heading);
  }
  const body = grid.createTBody();
  body.setAttribute("role", "rowgroup");
  for (const row of rows) {
    const line = body.insertRow();
    line.setAttribute("role", "row");
    for (const [index, value] of row.entries()) {
      const cell = line.insertCell();
      cell.setAttribute("role", "cell");
      const label = element("span", headings[index], "table-label");
      label.setAttribute("aria-hidden", "true");
      cell.append(label, value instanceof Node ? value : element("span", value ?? DASH));
    }
  }
  container.append(grid);
  return container;
}

function seconds(value) {
  return value == null ? DASH : `${value.toFixed(2)} s`;
}

function coordinates(span) {
  return span ? `[${span.start}, ${span.end})` : DASH;
}

function updateForm() {
  const tooLarge = Boolean(config && encoder.encode(source.value).length > config.maxTextBytes);
  const showingError = !sourceError.hidden;
  if (showingError !== tooLarge) {
    sourceError.textContent = tooLarge
      ? `원문이 ${integer.format(config.maxTextBytes)}바이트를 초과했습니다. 원문을 줄여 주세요.` : "";
    sourceError.hidden = !tooLarge;
  }
  source.setAttribute("aria-invalid", String(tooLarge));
  source.readOnly = busy;
  modelSelect.disabled = busy || !config;
  analyzeButton.disabled = busy || !config || tooLarge || !source.value.trim();
  analyzeButton.textContent = busy ? "분석 중" : "분석 실행";
  byId("reset-button").disabled = busy;
}

function setState(state, label = "", activity = "") {
  byId("badge").dataset.state = state;
  byId("badge").textContent = label;
  byId("badge").hidden = !label;
  byId("activity").textContent = activity;
  byId("activity").hidden = !activity;
  byId("run-summary").hidden = state === "idle";
  byId("empty").hidden = state !== "idle";
}

function setError(message = "") {
  byId("error").textContent = message;
  byId("error").hidden = !message;
}

function setMetric(id, value) {
  const metric = byId(id);
  metric.textContent = value ?? "";
  metric.parentElement.hidden = value == null;
}

function clearResult() {
  byId("result-content").hidden = true;
  for (const id of ["evidence", "entities", "graph", "relations", "attributes", "stages",
    "rejections", "rules", "normalizations", "chunks", "json-output",
    "copy-status", "overview-diagnostics", "evidence-selection", "graph-detail",
    "graph-ui-status", "json-match-count"]) {
    byId(id).replaceChildren();
  }
  byId("copy-status").hidden = true;
  byId("graph-ui-status").hidden = true;
  byId("graph-inspector").open = true;
  for (const id of ["graph-zoom-in", "graph-zoom-out", "graph-fit"]) byId(id).onclick = null;
  for (const id of ["elapsed", "calls", "input-tokens", "output-tokens", "active-model"]) setMetric(id);
  byId("run-metrics").hidden = true;
  byId("evidence-selection").hidden = true;
  byId("reset-evidence").hidden = true;
  byId("json-search").value = "";
  byId("copy-fallback").value = "";
  byId("copy-fallback").hidden = true;
  foldedJson.clear();
  cancelAnimationFrame(jsonRenderFrame);
  evidenceView = null;
  graphView = null;
  resultJson = "";
  setError();
}

function activateTab(selected, focus = false) {
  for (const tab of tabs) {
    const active = tab === selected;
    tab.setAttribute("aria-selected", String(active));
    tab.tabIndex = active ? 0 : -1;
    byId(tab.getAttribute("aria-controls")).hidden = !active;
  }
  if (selected.id === "tab-json" && resultJson && !byId("json-output").firstChild) renderJsonTree();
  if (selected.id === "tab-graph") updateGraph();
  if (focus) selected.focus();
}

async function loadConfig() {
  try {
    const response = await fetch("/api/config", {cache: "no-store", signal: AbortSignal.timeout(10000)});
    if (!response.ok) throw new Error("config");
    const {models, maxTextBytes, maxAnalysisSeconds} = await response.json();
    for (const model of models) modelSelect.append(new Option(model.label, model.id));
    config = {models, maxTextBytes, maxAnalysisSeconds};
    updateForm();
  } catch {
    setState("failed", "연결 오류");
    setError("모델 목록을 불러오지 못했습니다. Developer Demo 서버를 확인한 뒤 페이지를 새로고침하세요.");
  }
}

function highlight(points, spans, selected = false) {
  const merged = [];
  const sorted = [...spans].sort((a, b) => a.start - b.start || a.end - b.end);
  for (const {start, end} of sorted) {
    const previous = merged.at(-1);
    if (previous && start <= previous.end) previous.end = Math.max(previous.end, end);
    else merged.push({start, end});
  }
  const content = document.createDocumentFragment();
  let position = 0;
  for (const {start, end} of merged) {
    content.append(points.slice(position, start).join(""));
    const mark = element("mark", points.slice(start, end).join(""));
    if (selected) mark.dataset.selected = "true";
    content.append(mark);
    position = end;
  }
  content.append(points.slice(position).join(""));
  replace("evidence", content);
}

function showEvidence(spans, label) {
  if (!evidenceView) return;
  const selected = Boolean(spans);
  highlight(evidenceView.points, spans ?? evidenceView.spans, selected);
  byId("evidence-selection").hidden = !selected;
  byId("evidence-selection").textContent = label ?? "";
  byId("reset-evidence").hidden = !selected;
  if (selected) {
    const reveal = () => {
      activateTab(byId("tab-evidence"), true);
      byId("evidence").querySelector('mark[data-selected="true"]')?.scrollIntoView({block: "nearest"});
    };
    if (document.fullscreenElement === byId("graph-workbench")) {
      document.exitFullscreen().then(reveal, reveal);
    } else {
      reveal();
    }
  }
}

function svg(tag, attributes = {}, value) {
  const node = document.createElementNS(svgNamespace, tag);
  for (const [name, attribute] of Object.entries(attributes)) node.setAttribute(name, attribute);
  if (value != null) node.textContent = value;
  return node;
}

function claimState(item) {
  return [
    item.polarity === "negative" ? "부정" : "긍정",
    certaintyNames.get(item.certainty) ?? item.certainty,
    item.is_hypothetical ? "가정" : "",
  ].filter(Boolean).join(" · ");
}

function graphLayout(ids, relations, vertical, nodeWidth) {
  const outgoing = new Set(relations.map((edge) => edge.subject.entity_id));
  const incoming = new Set(relations.map((edge) => edge.object.entity_id));
  const sources = ids.filter((id) => outgoing.has(id) && !incoming.has(id));
  const middle = ids.filter((id) => outgoing.has(id) && incoming.has(id));
  const targets = ids.filter((id) => incoming.has(id) && !outgoing.has(id));
  const detached = ids.filter((id) => !incoming.has(id) && !outgoing.has(id));
  const columns = [sources, middle, targets].filter((column) => column.length);
  if (columns.length === 1 && middle.length > 1) columns.push(columns[0].splice(Math.ceil(middle.length / 2)));
  const positions = new Map();
  const flowStep = vertical ? 158 : nodeWidth + 218;
  const rowStep = vertical ? nodeWidth + 18 : 116;
  columns.forEach((column, index) => column.forEach((id, row) => {
    const flow = (index - (columns.length - 1) / 2) * flowStep;
    const cross = (row - (column.length - 1) / 2) * rowStep;
    positions.set(id, vertical ? {x: cross, y: flow} : {x: flow, y: cross});
  }));
  const firstDetachedY = positions.size ? Math.max(...[...positions.values()].map((point) => point.y)) + 110 : 0;
  const groups = Math.min(vertical ? 1 : 3, detached.length);
  detached.forEach((id, index) => {
    const row = Math.floor(index / groups);
    const columnsInRow = Math.min(groups, detached.length - row * groups);
    positions.set(id, {
      x: (index % groups - (columnsInRow - 1) / 2) * (nodeWidth + 24),
      y: firstDetachedY + row * (nodeHeight + 20),
    });
  });
  return positions;
}

function graphPath(from, to, lane, vertical, nodeWidth) {
  const flowAxis = vertical ? "y" : "x";
  const crossAxis = vertical ? "x" : "y";
  const point = (flow, cross) => ({[flowAxis]: flow, [crossAxis]: cross});
  const nodeEdge = (vertical ? nodeHeight : nodeWidth) / 2;
  const loop = from === to;
  const sameLevel = from[flowAxis] === to[flowAxis];
  const direction = sameLevel ? (from[flowAxis] > 0 ? -1 : 1) : Math.sign(to[flowAxis] - from[flowAxis]);
  const arrival = sameLevel ? direction : -direction;
  const start = point(from[flowAxis] + direction * nodeEdge, from[crossAxis] - (loop ? 17 : 0));
  const end = point(to[flowAxis] + arrival * (nodeEdge + 4), to[crossAxis] + (loop ? 17 : 0));
  const shift = lane * 65;
  const bend = sameLevel ? 78 + Math.abs(shift) : Math.abs(end[flowAxis] - start[flowAxis]) * .45;
  const c1 = point(start[flowAxis] + direction * bend, start[crossAxis] + (loop ? shift - 55 : shift));
  const c2 = point(end[flowAxis] + arrival * bend, end[crossAxis] + (loop ? shift + 55 : shift));
  return {
    path: "M " + start.x + " " + start.y + " C " + c1.x + " " + c1.y + ", " + c2.x + " " + c2.y + ", " + end.x + " " + end.y,
    x: (start.x + 3 * c1.x + 3 * c2.x + end.x) / 8,
    y: (start.y + 3 * c1.y + 3 * c2.y + end.y) / 8,
    controlPoints: [start, c1, c2, end],
  };
}

function graphTextFitter(graph) {
  const style = getComputedStyle(graph);
  const context = document.createElement("canvas").getContext("2d");
  return (value, kind, availableWidth) => {
    const size = style.getPropertyValue(`--graph-${kind}-size`);
    context.font = `${kind === "type" ? 500 : 650} ${size} ${style.fontFamily}`;
    const measure = (text) => context.measureText(text).width;
    const fullWidth = measure(value);
    if (fullWidth <= availableWidth) return {text: value, width: fullWidth};
    const points = Array.from(value).slice(0, 48);
    let short = `${points.join("")}…`;
    while (points.length && measure(short) > availableWidth) {
      points.pop();
      short = `${points.join("")}…`;
    }
    return {text: short, width: measure(short)};
  };
}

function graphRect(point, width, height) {
  return {x: point.x - width / 2, y: point.y - height / 2, width, height};
}

function graphLabel(point, width, height, occupied, vertical) {
  const size = vertical ? width : height;
  const offsets = [0, 1, -1, 2, -2, 3, -3];
  const candidates = offsets.map((step) => {
    const offset = step * (size + 10);
    return graphRect({x: point.x + (vertical ? offset : 0), y: point.y + (vertical ? 0 : offset)}, width, height);
  });
  return candidates.find((rect) => !occupied.some((item) => (
    rect.x < item.x + item.width + 5 && rect.x + rect.width + 5 > item.x &&
    rect.y < item.y + item.height + 5 && rect.y + rect.height + 5 > item.y
  ))) ?? candidates[0];
}

function textButton(label, action) {
  const button = element("button", label, "button secondary small");
  button.type = "button";
  button.addEventListener("click", action);
  return button;
}

function graphDetail(label, pairs, spans, excerpt) {
  const content = document.createDocumentFragment();
  const fields = element("dl", null, "graph-detail-list");
  for (const [name, value] of pairs) fields.append(element("dt", name), element("dd", value ?? DASH));
  content.append(fields);
  if (spans.length) {
    const list = element("ul", null, "graph-detail-evidence");
    for (const span of spans) list.append(element("li", coordinates(span) + "  " + excerpt(span)));
    content.append(list, textButton("원문에서 근거 보기", () => showEvidence(spans, label)));
  } else {
    content.append(placeholder("선택한 항목에 직접 연결된 원문 구간이 없습니다."));
  }
  byId("graph-inspector").open = true;
  replace("graph-detail", content);
}

function graphViewport(canvas, bounds, view, anchor) {
  const zoomIn = byId("graph-zoom-in");
  const zoomOut = byId("graph-zoom-out");
  const fit = byId("graph-fit");
  const {left, top, right, bottom} = bounds;
  const width = right - left;
  const height = bottom - top;
  const middleX = left + width / 2;
  const middleY = top + height / 2;
  let zoom = view.zoom ?? 1;
  let centerX = anchor?.x ?? middleX;
  let centerY = anchor?.y ?? middleY;
  let visibleWidth = width;
  let visibleHeight = height;
  let drag;
  function update() {
    const clientWidth = canvas.clientWidth;
    const clientHeight = canvas.clientHeight;
    if (!clientWidth || !clientHeight) return;
    const scale = Math.min(clientWidth / width, clientHeight / height, 1.1) * zoom;
    visibleWidth = clientWidth / scale;
    visibleHeight = clientHeight / scale;
    const panX = Math.max(0, (width - visibleWidth) / 2);
    const panY = Math.max(0, (height - visibleHeight) / 2);
    centerX = Math.max(middleX - panX, Math.min(middleX + panX, centerX));
    centerY = Math.max(middleY - panY, Math.min(middleY + panY, centerY));
    view.zoom = zoom;
    canvas.setAttribute("viewBox", [centerX - visibleWidth / 2, centerY - visibleHeight / 2, visibleWidth, visibleHeight].join(" "));
    canvas.dataset.zoomed = String(zoom > 1);
    byId("graph-zoom").value = Math.round(zoom * 100) + "%";
    zoomOut.disabled = zoom <= 1;
    zoomIn.disabled = zoom >= 40;
  }
  zoomIn.onclick = () => { zoom = Math.min(40, zoom * 1.3); update(); };
  zoomOut.onclick = () => { zoom = Math.max(1, zoom / 1.3); update(); };
  fit.onclick = () => { zoom = 1; update(); };
  canvas.addEventListener("pointerdown", (event) => {
    if (zoom <= 1 || event.button !== 0 || event.target.closest(".graph-interactive, .graph-hit")) return;
    const scale = canvas.clientWidth / visibleWidth;
    drag = {id: event.pointerId, x: event.clientX, y: event.clientY, centerX, centerY, scale};
    canvas.setPointerCapture(event.pointerId);
    canvas.dataset.panning = "true";
  });
  canvas.addEventListener("pointermove", (event) => {
    if (drag?.id !== event.pointerId) return;
    centerX = drag.centerX - (event.clientX - drag.x) / drag.scale;
    centerY = drag.centerY - (event.clientY - drag.y) / drag.scale;
    update();
  });
  canvas.addEventListener("lostpointercapture", () => {
    drag = undefined;
    delete canvas.dataset.panning;
  });
  canvas.addEventListener("focusin", (event) => {
    const target = event.target.closest(".graph-interactive");
    if (!target || !target.matches(":focus-visible")) return;
    const x = Number(target.dataset.x);
    const y = Number(target.dataset.y);
    if (Math.abs(x - centerX) > visibleWidth / 2 || Math.abs(y - centerY) > visibleHeight / 2) {
      centerX = x;
      centerY = y;
      update();
    }
  });
  return update;
}

function updateGraph() {
  const graph = byId("graph");
  if (!graphView || !graph.clientWidth) return;
  const direction = graph.clientWidth < 440 ? "compact" : graph.clientWidth < 620 ? "vertical" : "horizontal";
  if (graphView.direction !== direction) {
    graphView.direction = direction;
    graphView.resize = renderGraph(graphView, direction);
  } else {
    graphView.resize?.();
  }
}

function renderGraph(view, direction) {
  const {entities, relations, names, baseNames, mentions, excerpt, duplicateEntities, relationUnresolved, status} = view.data;
  const graph = byId("graph");
  const vertical = direction !== "horizontal";
  const compact = direction === "compact";
  const nodeWidth = compact ? 140 : 212;
  const inspector = byId("graph-inspector");
  const focusedKey = graph.contains(document.activeElement) ? document.activeElement.dataset.graphKey : null;
  const note = byId("graph-note");
  note.hidden = Boolean(relations.length);
  note.textContent = relationUnresolved
    ? "검증된 관계가 없습니다. 보류 또는 제외 사유는 검증 및 진단에서 확인할 수 있습니다."
    : status === "success"
      ? "분석 결과에 검증된 관계가 없습니다."
      : "검증된 관계가 없습니다. 확인된 분석 문제는 검증 및 진단에 표시됩니다.";
  byId("graph-legend").hidden = !relations.length;
  inspector.hidden = !entities.length;
  byId("graph-workbench").querySelector(".graph-controls").hidden = !entities.length;
  for (const id of ["graph-zoom-in", "graph-zoom-out", "graph-fit", "graph-fullscreen"]) {
    byId(id).disabled = !entities.length;
    if (!entities.length) byId(id).onclick = null;
  }
  byId("graph-zoom").value = "100%";
  if (!entities.length) {
    replace("graph", placeholder("그래프에 표시할 검증된 개체가 없습니다."));
    return;
  }
  if (!view.selected) replace("graph-detail", placeholder("개체 또는 관계를 선택하면 원문 근거를 볼 수 있습니다."));
  const positions = graphLayout(entities.map((item) => item.entity_id), relations, vertical, nodeWidth);
  const occupied = [...positions.values()].map((point) => graphRect(point, nodeWidth, nodeHeight));
  const bounds = {left: Infinity, top: Infinity, right: -Infinity, bottom: -Infinity};
  function include(rect) {
    const padding = 14;
    bounds.left = Math.min(bounds.left, rect.x - padding);
    bounds.top = Math.min(bounds.top, rect.y - padding);
    bounds.right = Math.max(bounds.right, rect.x + rect.width + padding);
    bounds.bottom = Math.max(bounds.bottom, rect.y + rect.height + padding);
  }
  occupied.forEach(include);
  const fitText = graphTextFitter(graph);
  const canvas = svg("svg", {class: "graph-canvas", role: "group",
    "aria-label": "개체 " + entities.length + "개와 방향 관계 " + relations.length + "개"});
  const definitions = svg("defs");
  const arrow = svg("marker", {id: "graph-arrow", viewBox: "0 0 10 10", refX: "9", refY: "5",
    markerWidth: "7", markerHeight: "7", orient: "auto"});
  arrow.append(svg("path", {d: "M 0 0 L 10 5 L 0 10 Z", fill: "context-stroke"}));
  definitions.append(arrow);
  const paths = svg("g", {"aria-hidden": "true"});
  const labels = svg("g");
  canvas.append(definitions, paths, labels);
  let clearSelection;
  let selectedPoint;
  let focusedItem;
  function addItem(group, {key, label, point, action, routeGroup, hit}) {
    group.classList.add("graph-interactive");
    group.setAttribute("role", "button");
    group.setAttribute("tabindex", "0");
    group.setAttribute("aria-label", label);
    group.setAttribute("aria-pressed", "false");
    group.dataset.graphKey = key;
    group.dataset.x = point.x;
    group.dataset.y = point.y;
    group.prepend(svg("title", {}, label));
    function markSelected() {
      clearSelection?.();
      clearSelection = () => {
        group.setAttribute("aria-pressed", "false");
        delete group.dataset.selected;
        if (routeGroup) delete routeGroup.dataset.selected;
      };
      group.setAttribute("aria-pressed", "true");
      group.dataset.selected = "true";
      if (routeGroup) routeGroup.dataset.selected = "true";
      view.selected = key;
    }
    function select() {
      markSelected();
      action();
    }
    group.addEventListener("click", select);
    hit?.addEventListener("click", select);
    group.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        select();
      }
    });
    labels.append(group);
    if (view.selected === key) {
      markSelected();
      selectedPoint = point;
    }
    if (focusedKey === key) focusedItem = {group, point};
  }

  const pairs = new Map();
  for (const item of relations) {
    const pair = [item.subject.entity_id, item.object.entity_id].sort().join("/");
    if (!pairs.has(pair)) pairs.set(pair, []);
    pairs.get(pair).push(item);
  }
  for (const edges of pairs.values()) {
    edges.forEach((item, index) => {
      const from = positions.get(item.subject.entity_id);
      const to = positions.get(item.object.entity_id);
      const route = graphPath(from, to, index - (edges.length - 1) / 2, vertical, nodeWidth);
      const color = {"data-polarity": item.polarity,
        "data-certainty": item.certainty, "data-hypothetical": item.is_hypothetical};
      const group = svg("g", {class: "graph-edge", ...color});
      const routeGroup = svg("g", {class: "graph-route", ...color});
      const state = claimState(item);
      const relationName = names.get(item.subject.entity_id) + " → " + item.predicate + " → " + names.get(item.object.entity_id);
      const predicate = fitText(item.predicate, "edge", compact ? 127 : 196);
      const qualifier = fitText(compact ? state.replace("판단 불가", "미상") : state, "type", compact ? 127 : 196);
      const width = Math.ceil(Math.max(predicate.width, qualifier.width) + 20);
      const labelPoint = compact && from.x !== to.x && edges.length === 1
        ? {x: Math.abs(from.x) > Math.abs(to.x) ? from.x : to.x, y: route.y} : route;
      const rect = graphLabel(labelPoint, width, 49, occupied, vertical);
      occupied.push(rect);
      include(rect);
      for (const point of route.controlPoints) include(graphRect(point, 0, 0));
      const point = {x: rect.x + rect.width / 2, y: rect.y + rect.height / 2};
      const hit = svg("path", {class: "graph-hit", d: route.path});
      routeGroup.append(svg("path", {class: "graph-stroke", d: route.path, "marker-end": "url(#graph-arrow)"}), hit);
      if (point.x !== route.x || point.y !== route.y) {
        routeGroup.append(svg("line", {class: "graph-label-link", x1: route.x, y1: route.y, x2: point.x, y2: point.y}));
      }
      paths.append(routeGroup);
      group.append(
        svg("rect", {...rect, rx: 5}),
        svg("text", {"text-anchor": "middle", x: point.x, y: rect.y + 19}, predicate.text),
        svg("text", {"text-anchor": "middle", x: point.x, y: rect.y + 38, class: "graph-state"}, qualifier.text),
      );
      addItem(group, {key: "relation:" + item.statement_id, label: relationName + " · " + state, point, routeGroup, hit,
        action: () => graphDetail(relationName, [
          ["관계", relationName], ["주장 상태", state], ["관계 ID", item.statement_id],
        ], item.source_spans, excerpt)});
    });
  }

  for (const item of entities) {
    const point = positions.get(item.entity_id);
    const name = names.get(item.entity_id);
    const short = fitText(baseNames.get(item.entity_id), "name", nodeWidth - 20).text;
    const type = entityTypes.get(item.entity_type) ?? item.entity_type;
    const spans = item.mention_ids.map((id) => mentions.get(id)).filter(Boolean);
    const location = duplicateEntities.has(item.entity_id) && spans.length ? coordinates(spans[0]) : null;
    const group = svg("g", {class: "graph-node", "data-type": item.entity_type});
    group.append(
      svg("rect", {...graphRect(point, nodeWidth, nodeHeight), rx: 6}),
      svg("text", {class: "graph-name", "text-anchor": "middle", x: point.x, y: point.y - (location ? 13 : 5)}, short),
      svg("text", {class: "graph-type", "text-anchor": "middle", x: point.x, y: point.y + (location ? 8 : 17)}, type),
    );
    if (location) group.append(svg("text", {class: "graph-type", "text-anchor": "middle", x: point.x, y: point.y + 25}, location));
    addItem(group, {key: "entity:" + item.entity_id, label: name + " · " + type, point,
      action: () => graphDetail(name, [["개체", name], ["유형", type], ["개체 ID", item.entity_id]], spans, excerpt)});
  }

  replace("graph", canvas);
  const resize = graphViewport(canvas, bounds, view, focusedItem?.point ?? selectedPoint);
  resize();
  focusedItem?.group.focus({preventScroll: true});
  return resize;
}

function tokenCount(chunks, field, calls) {
  const known = chunks.map((chunk) => chunk.metadata?.[field]).filter((value) => Number.isSafeInteger(value));
  if (!known.length) return calls ? "미확인" : "0";
  const total = integer.format(known.reduce((sum, value) => sum + BigInt(value), 0n));
  return known.length === calls ? total : `${total} (${known.length}/${calls}회)`;
}

function diagnosticRecords(trace) {
  const rejections = trace.rejections.map((item) => ({
    ...item,
    disposition: ["llm", "chunking"].includes(item.stage) ||
      ["claim_not_verified", "unresolved_reference", "unresolved_alias",
        "unresolved_coreference"].includes(item.reason)
      ? "unresolved" : "excluded",
    code: item.reason === "unresolved_coreference" ? item.reason : (item.category ?? item.reason),
  }));
  const findings = (trace.findings ?? []).map((item) => ({
    ...item,
    stage: "semantics",
    code: item.reason,
  }));
  return [...rejections, ...findings];
}

function reasonLabel(record) {
  const missing = record.code === "llm_candidate_missing";
  if (missing) return record.kind === "attribute" ? "LLM 속성 후보 누락" : "LLM 관계 후보 누락";
  const summary = reasons.get(record.code) ?? reasons.get(record.reason);
  return summary ?? "엔진 진단 기록";
}

const dispositions = new Map(Object.entries({excluded: "제외", unresolved: "미해결", recovered: "규칙으로 복구"}));

function renderOverview(result, records) {
  const grouped = new Map();
  for (const record of records) {
    const message = dispositions.get(record.disposition) + " · " + reasonLabel(record);
    grouped.set(message, (grouped.get(message) ?? 0) + 1);
  }
  const summary = element("div", null, "notice");
  summary.dataset.status = result.status;
  if (result.status === "success" && !records.length) {
    summary.append(element("p", "기록된 보류·제외 없이 분석을 완료했습니다."));
  } else {
    const description = {
      success: "분석을 완료했습니다.",
      partial: "일부 후보의 검증 또는 처리가 완료되지 않았습니다.",
      failed: "검증된 결과를 반환할 수 없었습니다.",
    }[result.status];
    summary.append(element("p", description));
    if (grouped.size) {
      const list = element("ul");
      for (const [message, count] of [...grouped].slice(0, 4)) list.append(element("li", message + " (" + count + "건)"));
      summary.append(list);
    }
    summary.append(textButton("진단 상세 보기", () => activateTab(byId("tab-validation"), true)));
  }
  replace("overview-diagnostics", summary);
}

function jsonLine(line, matches) {
  const content = document.createDocumentFragment();
  let currentMatch = 0;
  function appendRange(start, end, className) {
    if (start === end) return;
    const target = className ? element("span", null, className) : content;
    let offset = start;
    while (currentMatch < matches.length && matches[currentMatch].start < end) {
      const match = matches[currentMatch];
      const from = Math.max(offset, match.start);
      const to = Math.min(end, match.end);
      if (from < to) {
        target.append(line.slice(offset, from), element("mark", line.slice(from, to)));
        offset = to;
      }
      if (match.end > end) break;
      currentMatch++;
    }
    target.append(line.slice(offset, end));
    if (className) content.append(target);
  }

  let offset = 0;
  const tokens = /"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|\b(?:true|false|null)\b/g;
  for (const token of line.matchAll(tokens)) {
    const value = token[0];
    const end = token.index + value.length;
    const className = value[0] === '"'
      ? (/^\s*:/.test(line.slice(end)) ? "json-key" : "json-string")
      : (/^-?\d/.test(value) ? "json-number" : "json-literal");
    appendRange(offset, token.index);
    appendRange(token.index, end, className);
    offset = end;
  }
  appendRange(offset, line.length);
  return content;
}

function renderJsonTree() {
  const query = byId("json-search").value;
  const search = query ? new RegExp(query.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "giu") : null;
  const root = document.createDocumentFragment();
  const parents = [root];
  const lines = resultJson.split("\n");
  let count = 0;
  lines.forEach((line, index) => {
    const matches = search ? [...line.matchAll(search)].map((match) => ({
      start: match.index,
      end: match.index + match[0].length,
    })) : [];
    count += matches.length;
    const text = jsonLine(line, matches);
    if (index < lines.length - 1) text.append("\n");
    const last = line.at(-1);
    if (last === "{" || last === "[") {
      const branch = element("details");
      const summary = element("summary");
      summary.dataset.folded = last === "{" ? " … }" : " … ]";
      summary.append(text);
      branch.open = Boolean(search) || !foldedJson.has(index);
      branch.addEventListener("toggle", () => {
        if (search || !branch.isConnected) return;
        if (branch.open) foldedJson.delete(index);
        else foldedJson.add(index);
      });
      branch.append(summary);
      parents.at(-1).append(branch);
      parents.push(branch);
    } else {
      const row = element("div", null, "json-line");
      row.append(text);
      parents.at(-1).append(row);
      if (/^\s*[}\]],?$/.test(line) && parents.length > 1) parents.pop();
    }
  });
  replace("json-output", root);
  byId("json-match-count").textContent = search ? count + "건 일치" : "";
}

function renderResult(event) {
  const {result, trace, model, result_json: json, display_values: values} = event;
  const points = Array.from(result.input.text);
  const excerpt = (span) => span ? points.slice(span.start, span.end).join("") : DASH;
  const mentions = new Map(result.mentions.map((item) => [item.mention_id, item.source_span]));
  const provenance = new Map(trace.mentions.map((item) => [item.mention_id, item.sources]));
  const baseNames = new Map(result.entities.map((entity) => [entity.entity_id,
    [...new Set(entity.mention_ids.map((id) => excerpt(mentions.get(id))))].join(" / ") || entity.entity_id,
  ]));
  const names = new Map(baseNames);
  const nameCounts = new Map();
  const duplicateEntities = new Set();
  for (const name of names.values()) nameCounts.set(name, (nameCounts.get(name) ?? 0) + 1);
  for (const entity of result.entities) {
    const name = names.get(entity.entity_id);
    if (nameCounts.get(name) > 1) {
      duplicateEntities.add(entity.entity_id);
      names.set(entity.entity_id, `${name} ${coordinates(mentions.get(entity.mention_ids[0]))}`);
    }
  }
  const relations = result.statements.filter((item) => item.object.kind === "entity");
  const attributes = result.statements.filter((item) => item.object.kind === "literal");
  const records = diagnosticRecords(trace);
  const nonRecovered = records.filter((item) => item.disposition !== "recovered");

  evidenceView = {
    points, spans: [...mentions.values(), ...result.statements.flatMap((item) => item.source_spans)],
  };
  showEvidence();
  byId("entity-count").textContent = result.entities.length;
  byId("overview-entity-count").textContent = result.entities.length;
  byId("overview-attribute-count").textContent = attributes.length;
  byId("overview-relation-count").textContent = relations.length;
  byId("verified-count").textContent = result.entities.length + result.statements.length;
  byId("held-count").textContent = nonRecovered.length;
  renderOverview(result, records);
  replace("entities", table(["개체", "유형", "원문 위치", "출처", "식별자"], result.entities.map((item) => [
    names.get(item.entity_id), item.entity_type, item.mention_ids.map((id) => coordinates(mentions.get(id))).join(", "),
    [...new Set(item.mention_ids.flatMap((id) => provenance.get(id) ?? []))].join(", ") || DASH,
    item.identifiers.map((value) => `${value.namespace}=${value.value}${value.issuer ? " · 발급자 " + value.issuer : ""}`).join(", ") || DASH,
  ]), "검증된 개체가 없습니다."));

  for (const [id, count, list, empty] of [["relations", "relation-count", relations, "검증된 관계가 없습니다."],
    ["attributes", "attribute-count", attributes, "검증된 속성이 없습니다."]]) {
    byId(count).textContent = list.length;
    replace(id, table(["주체", "술어", "대상", "주장 상태", "원문 근거"], list.map((item) => {
      const subject = names.get(item.subject.entity_id);
      const notes = element("div", null, "evidence-cell");
      notes.append(...item.source_spans.map((span) => element("p", coordinates(span) + "  " + excerpt(span))));
      if (item.source_spans.length) {
        notes.append(textButton("원문 보기", () => showEvidence(item.source_spans, subject + " · " + item.predicate)));
      }
      return [
        subject, item.predicate,
        item.object.kind === "entity" ? names.get(item.object.entity_id) : values.statements[item.statement_id],
        claimState(item), notes,
      ];
    }), empty));
  }
  graphView = {data: {
    entities: result.entities, relations, names, baseNames, mentions, excerpt, duplicateEntities,
    relationUnresolved: nonRecovered.some((item) => item.kind === "relation" || item.code === "unsupported_relation" || item.code === "direction_mismatch"),
    status: result.status,
  }};

  byId("stages").replaceChildren(...trace.stages.map(({stage, status}) => {
    const chip = element("span", `${stageNames.get(stage) ?? stage} · ${stageStatuses.get(status) ?? status}`, "stage");
    chip.dataset.status = status;
    return chip;
  }));
  replace("rejections", table(["처리", "단계", "사유", "원문 근거"], records.map((item) => {
    const reason = element("div");
    const summary = reasonLabel(item);
    const detail = reasons.get(item.reason);
    reason.append(element("p", summary));
    if (item.category && detail && detail !== summary) reason.append(element("p", detail, "context"));
    reason.append(element("code", item.reason, "diagnostic-code"));
    const location = item.source_span
      ? coordinates(item.source_span) + "  " + excerpt(item.source_span)
      : (item.chunk_start == null ? DASH : "분할 시작 " + item.chunk_start);
    return [dispositions.get(item.disposition), stageNames.get(item.stage) ?? item.stage, reason, location];
  }), "보류·제외 또는 복구 기록이 없습니다."));
  replace("rules", table(["유형", "위치", "원문", "정규값"], trace.rule_candidates.map((item, index) => [
    item.kind, coordinates(item.source_span), excerpt(item.source_span), values.rule_candidates[index],
  ]), "규칙에서 탐지한 후보가 없습니다."));
  replace("normalizations", table(["위치", "정규화 전", "정규화 후"], trace.normalizations.map((item, index) => [
    coordinates(item.source_span), excerpt(item.source_span), values.normalizations[index],
  ]), "정규화 기록이 없습니다."));
  replace("chunks", table(["원문 위치", "모델", "시간", "입력 토큰", "출력 토큰", "오류"], trace.chunks.map((item) => [
    coordinates(item), item.metadata?.model, item.error === "unprocessed" ? DASH : seconds(item.elapsed_seconds),
    item.metadata?.input_tokens, item.metadata?.output_tokens, reasons.get(item.error) ?? item.error,
  ]), "모델 호출 기록이 없습니다."));

  resultJson = json;
  setMetric("elapsed", seconds(trace.elapsed_seconds));
  setMetric("calls", `${trace.llm_calls}회`);
  setMetric("input-tokens", tokenCount(trace.chunks, "input_tokens", trace.llm_calls));
  setMetric("output-tokens", tokenCount(trace.chunks, "output_tokens", trace.llm_calls));
  const observedModels = new Set(trace.chunks.map((chunk) => chunk.metadata?.model).filter(Boolean));
  byId("model-label").textContent = observedModels.size ? "사용 모델" : "요청 모델";
  setMetric("active-model", observedModels.size ? [...observedModels].join(" · ") : model);
  setState(result.status, result.status.toUpperCase());
  activateTab(tabs[0]);
  byId("result-content").hidden = false;
}

function onProgress(message) {
  const label = {
    started: "서버에서 분석을 시작했습니다.",
    llm: `Ollama 호출 ${message.call}회차 응답 대기 중`,
    validation: `분할 ${message.call} 응답 처리 중`,
  }[message.stage];
  if (label) byId("activity").textContent = label;
  if (message.call != null) setMetric("calls", `${message.call}회`);
}

async function readEvents(response) {
  if (!response.body || !response.headers.get("content-type")?.startsWith("application/x-ndjson")) {
    throw new Error("network_error");
  }
  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
  let pending = "";
  try {
    while (true) {
      const {done, value} = await reader.read();
      if (done) break;
      const lines = (pending + value).split("\n");
      pending = lines.pop();
      for (const line of lines) {
        if (!line) continue;
        const message = JSON.parse(line);
        if (message.type === "progress") onProgress(message);
        if (message.type === "result" || message.type === "error") return message;
      }
    }
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
  throw new Error("network_error");
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  updateForm();
  if (busy || analyzeButton.disabled) return;
  const data = {model: modelSelect.value, text: source.value};

  busy = true;
  updateForm();
  clearResult();
  setState("running", "분석 중", "서버에 분석을 요청했습니다.");
  byId("run-metrics").hidden = false;
  const start = performance.now();
  const updateElapsed = () => setMetric("elapsed", seconds((performance.now() - start) / 1000));
  updateElapsed();
  const timer = setInterval(updateElapsed, 100);
  const signal = AbortSignal.timeout((config.maxAnalysisSeconds ?? 180) * 1000 + 15000);
  try {
    const response = await fetch("/api/analyze", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify(data), cache: "no-store", signal,
    });
    const terminal = response.ok ? await readEvents(response) : await response.json();
    clearInterval(timer);
    if (terminal.type !== "result") throw new Error(terminal.code);
    renderResult(terminal);
  } catch (error) {
    clearInterval(timer);
    updateElapsed();
    const code = signal.aborted ? "network_timeout" : error.message;
    const message = errors.get(code) ?? (code === "network_error" || error instanceof TypeError
      ? errors.get("network_error") : "서버가 분석 요청을 완료하지 못했습니다.");
    setState("failed", "요청 오류");
    setError(message);
  } finally {
    busy = false;
    updateForm();
  }
});

source.addEventListener("input", updateForm);
byId("reset-button").addEventListener("click", () => {
  if (busy) return;
  form.reset();
  if (config) modelSelect.value = config.models[0].id;
  clearResult();
  updateForm();
  setState("idle");
  source.focus();
});
for (const [index, tab] of tabs.entries()) {
  tab.addEventListener("click", () => activateTab(tab));
  tab.addEventListener("keydown", (event) => {
    const target = {ArrowLeft: (index + tabs.length - 1) % tabs.length,
      ArrowRight: (index + 1) % tabs.length, Home: 0, End: tabs.length - 1}[event.key];
    if (target === undefined) return;
    event.preventDefault();
    activateTab(tabs[target], true);
  });
}
byId("copy").addEventListener("click", async () => {
  const value = resultJson;
  if (!value) return;
  const status = byId("copy-status");
  const fallback = byId("copy-fallback");
  try {
    await navigator.clipboard.writeText(value);
    if (value !== resultJson) return;
    fallback.hidden = true;
    status.textContent = "JSON을 복사했습니다.";
  } catch {
    if (value !== resultJson) return;
    fallback.value = value;
    fallback.hidden = false;
    fallback.focus();
    fallback.select();
    status.textContent = "자동 복사에 실패했습니다. 선택된 JSON을 복사하세요.";
  }
  status.hidden = false;
});
byId("json-search").addEventListener("input", () => {
  cancelAnimationFrame(jsonRenderFrame);
  jsonRenderFrame = requestAnimationFrame(renderJsonTree);
});
byId("reset-evidence").addEventListener("click", () => {
  showEvidence();
  byId("source-evidence").focus();
});
byId("graph-fullscreen").addEventListener("click", async () => {
  const status = byId("graph-ui-status");
  const frame = byId("graph-workbench");
  status.hidden = true;
  try {
    if (document.fullscreenElement === frame) await document.exitFullscreen();
    else await frame.requestFullscreen();
  } catch {
    status.textContent = "브라우저에서 전체 화면을 열 수 없습니다.";
    status.hidden = false;
  }
});
document.addEventListener("fullscreenchange", () => {
  const expanded = document.fullscreenElement === byId("graph-workbench");
  const button = byId("graph-fullscreen");
  button.textContent = expanded ? "전체 화면 닫기" : "전체 화면";
});

updateForm();
loadConfig();
const graphResize = new ResizeObserver(updateGraph);
graphResize.observe(byId("graph"));
