// SECURITY: attacker-controlled strings (usernames etc.) are untrusted. Only ever use
// textContent / createElement here, never innerHTML, so a username like "<img onerror=...>" is inert.
const $ = (id) => document.getElementById(id);
const el = (tag, text, cls) => {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (cls) e.className = cls;
  return e;
};
const get = async (path) => {
  const r = await fetch(`/api/v1/stats/${path}`);
  if (!r.ok) throw new Error(`${path}: ${r.status}`);
  return r.json();
};

async function render() {
  try {
    const [summary, usernames, timeline, alerts, recs] = await Promise.all(
      ["summary", "top-usernames", "timeline", "alerts", "recommendations"].map(get));

    const src = $("source");
    src.textContent = summary.data_source === "demo" ? "DEMO DATA (synthetic)" : "LIVE";
    src.className = `badge ${summary.data_source}`;

    const cards = $("cards");
    cards.replaceChildren();
    [["Total events", summary.total_events], ["Unique sources", summary.unique_ips],
     ["Last 24h", summary.events_last_24h]].forEach(([label, value]) => {
      const c = el("div", undefined, "card");
      c.append(el("div", value.toLocaleString(), "big"), el("div", label));
      cards.append(c);
    });

    const max = Math.max(1, ...timeline.map((p) => p.count));
    $("timeline").replaceChildren(...timeline.map((p) => {
      const bar = el("div", undefined, "bar");
      bar.style.height = `${(p.count / max) * 100}%`;
      bar.title = `${new Date(p.hour).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}: ${p.count}`;
      return bar;
    }));

    $("usernames").replaceChildren(...usernames.map((u) => el("li", `${u.value} — ${u.count}`)));

    const tbody = $("alerts").querySelector("tbody");
    tbody.replaceChildren(...alerts.map((a) => {
      const tr = el("tr");
      [[a.severity, `sev ${a.severity}`], [a.rule], [a.attack_technique], [a.src_ip],
       [String(a.count)], [a.description]].forEach(([t, c]) => tr.append(el("td", t, c)));
      return tr;
    }));

    $("recs").replaceChildren(...recs.map((r) => {
      const li = el("li");
      li.append(el("strong", `[${r.priority}] ${r.title}: `), document.createTextNode(r.detail));
      return li;
    }));
  } catch (err) {
    $("source").textContent = "API unavailable";
    console.error(err);
  }
}
render();
setInterval(render, 30000);
