const API = "http://localhost:8000/api/v1";
const KEY = "dev-only-change-me";
const $ = (id) => document.getElementById(id);

const samples = {
    search_docs: '{"query":"security","limit":5}',
    read_profile: '{"user_id":"demo-1"}',
    send_email: '{"to":"person@example.com","subject":"Test","body":"Hello"}',
    export_records: '{"dataset":"customers"}',
    run_shell: '{"cmd":"whoami"}'
};

$("tool").onchange = () => {
    $("args").value = samples[$("tool").value] || "{}";
};

function payload() {
    return {
        tool_name: $("tool").value,
        arguments: JSON.parse($("args").value),
        agent_id: "dashboard-demo"
    };
}

async function api(path, body) {
    const response = await fetch(API + path, {
        method: body ? "POST" : "GET",
        cache: "no-store",
        headers: {
            "X-API-Key": KEY,
            "Content-Type": "application/json",
            "Cache-Control": "no-cache"
        },
        ...(body ? { body: JSON.stringify(body) } : {})
    });

    const data = await response.json();

    if (!response.ok) {
        throw new Error(JSON.stringify(data));
    }

    return data;
}

function renderAudit(events) {
    const container = $("audit");
    container.replaceChildren();

    if (!events.length) {
        container.textContent = "No audit events found.";
        return;
    }

    events.forEach(event => {
        const item = document.createElement("div");
        item.className = "event";

        const title = document.createElement("b");
        title.textContent = event.tool_name;

        const details = document.createElement("div");
        details.textContent =
            ` — ${event.decision} (${event.risk_score})`;

        const reasons = document.createElement("small");
        reasons.textContent = (event.reasons || []).join("; ");

        item.append(title, details, document.createElement("br"), reasons);
        container.appendChild(item);
    });
}

async function load() {
    const button = $("refresh");
    button.disabled = true;
    button.textContent = "Refreshing...";

    try {
        const events = await api("/audit?limit=200");
        renderAudit(events);
    } catch (error) {
        $("audit").textContent = "Unable to load audit events: " + error.message;
    } finally {
        button.disabled = false;
        button.textContent = "Refresh";
    }
}

async function show(fn) {
    try {
        $("result").textContent = JSON.stringify(await fn(), null, 2);
        await load();
    } catch (error) {
        $("result").textContent = "Error: " + error.message;
    }
}

$("eval").onclick = () => show(() => api("/evaluate", payload()));
$("exec").onclick = () => show(() => api("/execute", payload()));
$("refresh").onclick = load;

load();


