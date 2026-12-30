"use strict";

// Device names are chosen by whoever built the device, so everything is
// written with textContent and never as HTML.

const $ = (id) => document.getElementById(id);

function el(tag, props = {}, ...children) {
  const { data, ...rest } = props;
  const node = Object.assign(document.createElement(tag), rest);
  Object.assign(node.dataset, data);
  node.append(...children.filter((c) => c !== null && c !== undefined));
  return node;
}

// ------------------------------------------------------------- access key

const fromAddress = new URLSearchParams(location.hash.slice(1)).get("key");
if (fromAddress) {
  sessionStorage.setItem("key", fromAddress);
  history.replaceState(null, "", "/");
}

async function ask(path, body) {
  const options = { headers: { Authorization: `Bearer ${sessionStorage.getItem("key")}` } };
  if (body) Object.assign(options, { method: "POST", body: JSON.stringify(body) });
  const reply = await fetch(path, options);
  const data = await reply.json();
  if (!reply.ok) throw Object.assign(new Error(data.error), { status: reply.status });
  return data;
}

// ------------------------------------------------------------------ words

const STATES = {
  gated: "Waiting for approval",
  probation: "Slowed down",
  approved: "Allowed",
  step_up: "Paused",
  blocked: "Blocked",
  removed: "Disconnected",
};

const RULES = {
  R01: ["Mixed device", "Blocks an unapproved keyboard that is also something else, such as a drive."],
  R02: ["Locked screen", "Blocks a new keyboard plugged in while the screen is locked."],
  R03: ["Unknown keyboard", "Holds a keyboard that was never approved."],
  R04: ["Changed keyboard", "Holds a known keyboard whose details changed."],
  R05: ["Same identity twice", "Holds a keyboard that claims to be one already connected."],
  R06: ["Probation", "Slows down keyboards the policy names, so bad input can be stopped in time."],
  R07: ["Machine speed", "Blocks a keyboard that types faster than a person can."],
  R08: ["Too regular", "Pauses a keyboard whose rhythm is more even than a person's."],
  R09: ["Early shortcut", "Pauses a recently connected keyboard that presses a risky shortcut."],
  R10: ["Shortcut after idle", "Pauses a risky shortcut when nobody was typing."],
  R11: ["Repeated failures", "Blocks a USB port for a while after failed attempts."],
  R12: ["Fast overall", "Pauses a keyboard that stays fast over many keys."],
};

const FIELD_NAMES = {
  port_path: "USB port", structure_hash: "USB descriptors", serial: "serial number",
  manufacturer: "manufacturer", product: "name", bcd_device: "device version",
  interface_classes: "device types", vendor_id: "vendor", product_id: "product",
};

const CLASS_NAMES = { "02": "modem or network adapter", "08": "USB drive", "0a": "data adapter",
  e0: "wireless adapter", ff: "vendor-specific device" };

const seconds = (ms) => (ms < 60000 ? `${Math.round(ms / 1000)} s` : `${Math.round(ms / 60000)} min`);

function why(event, changed) {
  if (!event) return "";
  const { rule, observed, limit, reason = "" } = event;
  const text = reason.charAt(0).toUpperCase() + reason.slice(1) + ".";
  if (observed === "confirmed" || event.state === "removed") return text;
  if (rule === "R01" && Array.isArray(observed))
    return `It is also a ${observed.map((c) => CLASS_NAMES[c] || `device of type ${c}`).join(" and a ")}, which a plain keyboard is not.`;
  if (rule === "R04" && changed && changed.length)
    return `${text} Changed: ${changed.map((f) => FIELD_NAMES[f] || f).join(", ")}.`;
  if (rule === "R07" && typeof observed === "number")
    return `${text} Keys came at most ${observed} ms apart; the limit is ${limit} ms.`;
  if (rule === "R09" && typeof observed === "number")
    return `${text} It was connected ${seconds(observed)} before; the limit is ${seconds(limit)}.`;
  if (rule === "R10" && typeof observed === "number")
    return `${text} Nobody typed for ${seconds(observed)}; the limit is ${seconds(limit)}.`;
  if (typeof observed === "number" && typeof limit === "number" && observed !== limit)
    return `${text} Observed ${observed}, limit ${limit}.`;
  return text;
}

const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
const usbId = (d) => `${d.vendor_id}:${d.product_id}`;
const nameOf = (d) => d.product || `Keyboard ${usbId(d)}`;
const keyLabel = (key) => key.replace(/^KEY_/, "");
const clock = (stamp) => new Date(stamp).toLocaleTimeString();

// -------------------------------------------------------------- rendering

const shown = {};

// Redraw a part only when its data changed, and keep the keyboard focus.
function draw(id, data, build) {
  const text = JSON.stringify(data);
  if (shown[id] === text) return;
  shown[id] = text;
  const focus = document.activeElement?.dataset?.focus;
  $(id).replaceChildren(...[build(data)].flat().filter(Boolean));
  if (focus) $(id).querySelector(`[data-focus="${CSS.escape(focus)}"]`)?.focus();
}

function drawPrompt(prompt, index, all) {
  const crowded = all.length > 1
    ? `${keyLabel(prompt.confirm_key)} only works while one device is waiting. ` : null;
  const device = prompt.device;
  const key = el("kbd", { className: "cap" }, keyLabel(prompt.confirm_key));
  const about = el("p", { className: "meta" },
    `${nameOf(device)}, USB ID ${usbId(device)}, port ${device.port_path}. `,
    el("span", { data: { expires: prompt.instance } }));
  if (prompt.kind === "step_up")
    return el("div", { className: "prompt" },
      el("h2", {}, `“${nameOf(device)}” is paused`),
      el("p", {}, "To let it continue, press ", key, " on a trusted keyboard, such as your built-in one. ", crowded,
        "If you did not press that shortcut, unplug it."),
      about);
  return el("div", { className: "prompt" },
    el("h2", {}, prompt.code ? "Type this code on the new keyboard" : "A new keyboard needs approval"),
    prompt.code
      ? el("div", { className: "code", role: "img", ariaLabel: `Code ${[...prompt.code].join(" ")}` },
          ...[...prompt.code].map((digit) => el("span", { className: "cap" }, digit)))
      : el("p", {}, "Only approvers can see the code."),
    el("p", {}, "Or press ", key, " on a trusted keyboard, such as your built-in one. ", crowded,
      "If you did not plug in a keyboard, unplug it. Anything typed until then is thrown away."),
    about);
}

function drawBoard(board) {
  const caps = Array.from({ length: Math.min(board.waiting, 24) }, () => el("i"));
  const out = board.state === "blocked" ? `${plural(board.keys.delivered, "key")} got through`
    : `${plural(board.keys.delivered, "key")} delivered`;
  const lost = board.keys.discarded ? ` ${plural(board.keys.discarded, "key")} thrown away.` : "";
  return el("div", { className: `board ${board.state}` },
    el("div", { className: "board-top" },
      el("span", {}, el("span", { className: "board-name" }, nameOf(board)), " ",
        el("span", { className: "meta" }, `${usbId(board)}, port ${board.port_path}`)),
      el("span", { className: "state" }, STATES[board.state] || board.state)),
    el("div", { className: "lane" },
      el("div", { className: "queue" },
        board.waiting ? el("span", {}, `${plural(board.waiting, "key")} held`) : null, ...caps),
      el("div", { className: "gate" }),
      el("div", { className: "out" }, out)),
    el("div", { className: "board-foot" }, el("p", { className: "why" }, board.why, lost),
    board.demo ? el("button", { onclick: () => act({ do: "unplug", instance: board.instance }),
      data: { focus: `unplug-${board.instance}` } }, "Unplug") : null));
}

const RECENT_MS = 10 * 60 * 1000;

// Blocking switches the USB device off, so it also leaves the list of
// connected keyboards. Say what happened to it instead of showing nothing.
function switchedOff(incidents) {
  const byPort = Object.fromEntries(incidents.map((i) => [i.port_path, i]));
  return Object.values(byPort).filter((i) => i.outcome === "blocked" && i.ended
    && Date.now() - new Date(i.ended) < RECENT_MS
    && i.events.some((e) => e.state === "blocked" && e.capability === "L1"));
}

function drawSwitchedOff(item) {
  const block = item.events.findLast((e) => e.state === "blocked");
  return el("div", { className: "board blocked" },
    el("div", { className: "board-top" },
      el("span", {}, el("span", { className: "board-name" }, `Keyboard ${usbId(item)}`), " ",
        el("span", { className: "meta" }, `port ${item.port_path}, ${clock(block.timestamp)}`)),
      el("span", { className: "state" }, "Blocked and switched off")),
    el("p", { className: "why" }, why(block, item.changed_fields),
      ` ${plural(item.keys.delivered || 0, "key")} got through. It stays off until you unplug it and plug it in again.`));
}

const open = new Set();

function drawIncident(item) {
  const details = el("details", { open: open.has(item.instance) },
    el("summary", { data: { focus: `incident-${item.instance}` } },
      `${item.vendor_id}:${item.product_id} on port ${item.port_path}`,
      el("span", { className: item.outcome || "" }, " ",
        el("span", { className: "state" }, STATES[item.outcome] || "")),
      el("span", { className: "meta" }, `${clock(item.started)}${item.ended ? ", disconnected" : ""}`)),
    el("div", { className: "scroll" }, el("table", {},
      el("thead", {}, el("tr", {}, ...["Time", "Result", "Why", "Rule"].map((t) => el("th", {}, t)))),
      el("tbody", {}, ...item.events.map((event) => el("tr", {},
        el("td", { className: "time" }, clock(event.timestamp)),
        el("td", {}, event.action === "DENIED_WRONG_CODE" ? "Wrong code" : STATES[event.state] || event.action),
        el("td", {}, event.reason ? why(event, item.changed_fields) : ""),
        el("td", {}, event.rule || "")))))));
  details.addEventListener("toggle", () =>
    details.open ? open.add(item.instance) : open.delete(item.instance));
  return details;
}

function drawRules(shield) {
  const status = (rule) => {
    if (shield.disabled_rules.includes(rule)) return ["Off in the policy", "off"];
    if (shield.inactive_rules.includes(rule))
      return [rule === "R06" ? "Off, no delay set" : "Off, limit not measured", "off"];
    if (shield.partial_rules.includes(rule)) return ["Only on probation", "off"];
    return ["On", ""];
  };
  return [
    el("div", { className: "scroll" }, el("table", {}, el("tbody", {}, ...Object.entries(RULES).map(([id, [name, text]]) => {
      const [label, className] = status(id);
      return el("tr", { className }, el("td", {}, id), el("td", {}, el("strong", {}, name)),
        el("td", {}, text), el("td", {}, label));
    })))),
    el("p", { className: "meta" }, `Policy “${shield.policy_version}”, hash ${shield.policy_hash.slice(0, 12)}`),
  ];
}

function drawPending(items) {
  if (!items.length) return [];
  return [el("h2", {}, "Other USB devices waiting"),
    ...items.map((item) => el("p", {}, el("strong", {}, nameOf(item.device)), " ",
      el("span", { className: "meta" }, `${usbId(item.device)}, port ${item.device.port_path}, risk ${item.risk.score}/100`))),
    el("p", { className: "meta" }, "Answer these in the SYMPACT tray app or with the service client.")];
}

function notice(title, text, command) {
  draw("notice", [title, text, command], () => [el("h2", {}, title), el("p", {}, text),
    command ? el("code", {}, command) : null]);
  $("notice").hidden = !title;
}

function render(state) {
  const demo = state.mode === "demo";
  const shield = state.connected && state.shield && !state.shield.stopped ? state.shield : null;
  $("demo").hidden = $("received-section").hidden = !demo;
  for (const id of ["boards-section", "rules-section"]) $(id).hidden = !shield;
  for (const id of ["history-section", "pending"]) $(id).hidden = !state.connected;
  $("audit-row").hidden = demo;

  const start = "sudo .venv/bin/python -m analyzer.service.main --shield --shield-release-after 300";
  if (!state.connected) notice("Not connected to SYMPACT", `${state.error} To start it:`, start);
  else if (state.shield?.stopped)
    notice("The shield has stopped", `Reason: ${state.shield.stopped}. Every keyboard types directly again.`);
  else if (!shield)
    notice("The shield is off", "SYMPACT is running, but it is not holding any keyboard input. To turn it on, stop the service and start it with:", start);
  else notice("", "");

  const prompts = shield ? state.prompts : [];
  const boards = shield ? shield.keyboards : [];
  $("status").textContent = !state.connected ? "Not connected"
    : !shield ? "Shield off"
    : `${demo ? "Simulation. " : ""}Shield on, ${plural(boards.length, "keyboard")} connected`;
  document.title = prompts.length ? "Approval needed: SYMPACT" : "SYMPACT keyboard shield";

  draw("prompts", prompts.map(({ expires_in, ...rest }) => rest), (list) => list.map(drawPrompt));
  for (const prompt of prompts) {
    const node = document.querySelector(`[data-expires="${CSS.escape(prompt.instance)}"]`);
    if (node) node.textContent = `Blocked in ${prompt.expires_in} s if nobody answers.`;
  }
  const spoken = prompts.map((p) => `${nameOf(p.device)} needs approval.`).join(" ");
  if ($("announce").textContent !== spoken) $("announce").textContent = spoken;

  const history = state.history || {};
  const incidents = history.incidents || [];
  const latest = Object.fromEntries(incidents.map((i) => [i.instance, i]));
  const off = demo ? [] : switchedOff(incidents);
  draw("boards", [boards.map((b) => {
    const events = latest[b.instance]?.events.filter((e) => e.state === b.state) || [];
    return { ...b, demo, why: why(events.at(-1), latest[b.instance]?.changed_fields) };
  }), off], ([list]) => list.length || off.length
    ? [...list.map(drawBoard), ...off.map(drawSwitchedOff)]
    : el("p", { className: "empty-text" }, demo ? "Nothing is plugged in. Choose a device on the left."
      : "No external keyboard is connected. Plug one in and it appears here. Your built-in keyboard is never held, so it is not listed."));

  draw("pending", state.pending || [], drawPending);
  draw("history", [history.ok, history.error, incidents], () => {
    if (state.connected && !history.ok)
      return el("p", { className: "empty-text" }, history.error === "not authorised"
        ? "Only members of sympact-approvers can see the history." : `History is not available: ${history.error}`);
    return incidents.length ? incidents.toReversed().map(drawIncident)
      : el("p", { className: "empty-text" }, "Nothing yet. Each connected keyboard gets an entry with every decision and its reason.");
  });
  if (shield)
    draw("rules", { policy_version: shield.policy_version, policy_hash: shield.policy_hash,
      inactive_rules: shield.inactive_rules, disabled_rules: shield.disabled_rules || [],
      partial_rules: shield.partial_rules || [] }, drawRules);
  if (demo) renderDemo(state);
}

// ------------------------------------------------------------- simulation

let newest = null;

function renderDemo(state) {
  const boards = state.shield.keyboards;
  draw("target", boards.map((b) => [b.instance, `${nameOf(b)}, port ${b.port_path}`]), (list) =>
    list.length ? list.map(([value, label]) => el("option", { value, selected: value === newest }, label))
      : el("option", { value: "" }, "Nothing plugged in"));
  $("target").disabled = $("chord").disabled = !boards.length;
  $("received").textContent = state.text || "Nothing";
  $("received").classList.toggle("empty", !state.text);
}

let queue = Promise.resolve();

// One request at a time, so keys arrive in the order they were typed.
function act(body) {
  queue = queue.then(async () => {
    try {
      const state = await ask("/api/demo", body);
      if (body.do === "plug") newest = state.shield.keyboards.at(-1)?.instance;
      render(state);
    } catch (error) { failed(error); }
  });
}

const NAMED = { Space: "SPACE", Enter: "ENTER", Backspace: "BACKSPACE", ShiftLeft: "LEFTSHIFT",
  ShiftRight: "RIGHTSHIFT", F12: "F12" };

function linuxKey(code) {
  const match = /^(?:Key([A-Z])|Digit([0-9])|Numpad([0-9]))$/.exec(code);
  if (match) return `KEY_${match[1] || match[2] || `KP${match[3]}`}`;
  return NAMED[code] ? `KEY_${NAMED[code]}` : null;
}

let typed = [];
let sending = null;

function typeKey(event) {
  if (event.ctrlKey || event.altKey || event.metaKey) return;
  const key = linuxKey(event.code);
  const instance = $("target").value;
  if (!key || !instance) return;
  event.preventDefault();
  typed.push([key, event.type === "keyup" ? 0 : event.repeat ? 2 : 1, event.timeStamp]);
  sending ??= setTimeout(() => {
    act({ do: "keys", instance, keys: typed.splice(0) });
    sending = null;
  }, 40);
}

$("typing").addEventListener("keydown", typeKey);
$("typing").addEventListener("keyup", typeKey);
$("plug").addEventListener("click", (event) => {
  const kind = event.target.dataset.kind;
  if (kind) act({ do: "plug", kind });
});
$("chord").addEventListener("click", () => act({ do: "chord", instance: $("target").value }));
$("confirm").addEventListener("click", () => act({ do: "confirm" }));
$("reset").addEventListener("click", () => act({ do: "reset" }));

// ------------------------------------------------------------------ audit

$("audit").addEventListener("click", async () => {
  const out = $("audit-result");
  $("audit").disabled = true;
  out.className = "";
  out.textContent = "Checking";
  try {
    const { ok, error, result } = await ask("/api/audit");
    if (!ok) out.textContent = `Not checked: ${error}`;
    else if (result.ok)
      out.textContent = `Intact: ${plural(result.entries, "entry").replace("entrys", "entries")} checked at ${new Date().toLocaleTimeString()}`;
    else {
      out.className = "bad";
      out.textContent = `Broken at line ${result.line}: ${result.reason}`;
    }
  } catch (error) { out.textContent = `Not checked: ${error.message}`; }
  $("audit").disabled = false;
});

// ---------------------------------------------------------------- polling

function failed(error) {
  // Never leave old data on the screen looking current.
  for (const id of ["prompts", "pending"]) draw(id, null, () => []);
  for (const id of ["demo", "received-section", "boards-section", "history-section", "rules-section"]) $(id).hidden = true;
  $("status").textContent = "Not connected";
  document.title = "SYMPACT keyboard shield";
  if (error.status === 401)
    notice("This address is out of date", "The access key changes each time the dashboard starts. Open the address it printed in the terminal.");
  else notice("The dashboard has stopped", "Start it again in the terminal, then open the new address it prints.",
    "python -m analyzer.shield.dashboard");
}

async function poll() {
  let wait = 1000;
  try {
    const state = await ask("/api/state");
    render(state);
    if (state.mode === "demo") wait = 250;
  } catch (error) { failed(error); }
  setTimeout(poll, wait);
}
poll();
