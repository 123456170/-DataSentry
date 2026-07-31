"""
DataSentry — AI-Powered Data Security Posture Management (DSPM) Platform
Portfolio demo. 100% synthetic data. No API keys, no external calls.
Run: streamlit run app.py
"""

import random
import string
import uuid
from datetime import datetime

import networkx as nx
import numpy as np
import pandas as pd
import plotly.graph_objects as go
import streamlit as st
from faker import Faker

# ---------------------------------------------------------------------------
# CONFIG & DETERMINISTIC SEEDING (for reproducible demo data)
# ---------------------------------------------------------------------------
st.set_page_config(page_title="DataSentry — DSPM Platform", layout="wide", page_icon="🛡️")

fake = Faker()
Faker.seed(42)
random.seed(42)
np.random.seed(42)

DATA_TYPES = ["PII", "PCI", "PHI", "CREDENTIALS", "PROPRIETARY"]
PERMISSIONS = ["internal", "contractor", "3rd-party", "public"]
PERMISSION_WEIGHT = {"internal": 10, "contractor": 25, "3rd-party": 30, "public": 40}
SENSITIVITY_WEIGHT = {"PII": 20, "PCI": 25, "PHI": 30, "CREDENTIALS": 30, "PROPRIETARY": 15}
IDENTITIES = [
    "Engineering-Team", "Finance-Team", "HR-Team", "Contractor-GroupA",
    "Contractor-GroupB", "ThirdParty-Vendor-X", "Public", "Data-Science-Team", "Support-Team",
]
ROLES = ["Admin", "Security Analyst", "Auditor (Read-Only)"]

COMPLIANCE_MAP = {
    "PII": [("GDPR", "Art. 5 & 32 — data minimization & security of processing"),
            ("CCPA", "§1798.100 — consumer right to know / reasonable security")],
    "PCI": [("PCI-DSS", "Req. 3 & 4 — protect stored/transmitted cardholder data")],
    "PHI": [("HIPAA", "§164.312 — technical safeguards")],
    "CREDENTIALS": [("SOC 2", "CC6.1 — logical access controls")],
    "PROPRIETARY": [("Internal IP Policy", "Trade secret handling standard")],
}

# Regex/pattern rules (Presidio-style) — simulate a classification pipeline.
# In a production build this stage would be backed by a transformer NER model
# (e.g. a fine-tuned BERT token classifier) layered on top of these rules;
# here the regex layer alone drives the offline, dependency-free demo.
REGEX_PATTERNS = {
    "PII": [
        (r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", 0.95),
        (r"\b\d{3}-\d{2}-\d{4}\b", 0.90),
        (r"\b\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b", 0.75),
    ],
    "PCI": [
        (r"\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2})[- ]?\d{4}[- ]?\d{4}[- ]?\d{1,4}\b", 0.92),
        (r"\bcvv[:=]?\s?\d{3,4}\b", 0.85),
    ],
    "PHI": [
        (r"\b(diagnosis|patient|prescription|icd-10|mrn|treatment plan)\b", 0.80),
    ],
    "CREDENTIALS": [
        (r"\bAKIA[0-9A-Z]{16}\b", 0.97),
        (r"\bsk-[a-zA-Z0-9]{20,}\b", 0.95),
        (r"password\s*=\s*['\"]?\S+", 0.85),
    ],
    "PROPRIETARY": [
        (r"\b(model_weights|source_code|proprietary|trade_secret|\.py|\.ipynb)\b", 0.70),
    ],
}
import re
COMPILED_PATTERNS = {
    dtype: [(re.compile(p, re.I), conf) for p, conf in plist]
    for dtype, plist in REGEX_PATTERNS.items()
}

# ---------------------------------------------------------------------------
# SYNTHETIC DATA GENERATION (mock connectors)
# ---------------------------------------------------------------------------
def rand_token(n=20):
    return "".join(random.choices(string.ascii_letters + string.digits, k=n))


def synth_value(dtype):
    if dtype == "PII":
        return random.choice([
            fake.email(), fake.phone_number(),
            f"{random.randint(100,999)}-{random.randint(10,99)}-{random.randint(1000,9999)}",
        ])
    if dtype == "PCI":
        return random.choice([fake.credit_card_number(), f"cvv:{random.randint(100,999)}"])
    if dtype == "PHI":
        return random.choice([
            "diagnosis: type-2 diabetes", "patient intake form",
            "prescription: metformin 500mg", "ICD-10 E11.9",
        ])
    if dtype == "CREDENTIALS":
        return random.choice([
            f"AKIA{rand_token(16).upper()}", f"sk-{rand_token(30)}",
            f"password='Pa{rand_token(8)}!'",
        ])
    if dtype == "PROPRIETARY":
        return random.choice([
            "model_weights_v3.pt", "source_code/core_algo.py", "trade_secret_formula.docx",
        ])
    return fake.word()


def make_asset(source, asset_type, name):
    possible_types = random.sample(DATA_TYPES, k=random.randint(1, 3))
    fields = []
    for dt in possible_types:
        for _ in range(random.randint(1, 3)):
            fields.append({"field_name": f"{dt.lower()}_field_{random.randint(1,99)}",
                            "sample_value": synth_value(dt)})
    return {
        "asset_id": str(uuid.uuid4())[:8],
        "source": source,
        "type": asset_type,
        "name": name,
        "owner": fake.name(),
        "last_accessed_days": random.choice([1, 3, 10, 20, 45, 90, 120, 200, 400]),
        "encrypted": random.random() > 0.35,
        "permission": random.choices(PERMISSIONS, weights=[50, 20, 15, 15])[0],
        "fields": fields,
        "accessible_by": random.sample(IDENTITIES, k=random.randint(1, 3)),
        "archived": False,
        "rotated": False,
        "risk_history": [],
    }


def generate_s3_assets(n=8):
    return [make_asset("S3-Object-Storage", "bucket-object",
                        f"s3://datasentry-{fake.word()}-bucket/{fake.word()}/") for _ in range(n)]


def generate_sql_assets(n=8):
    return [make_asset("Relational-DB (Postgres)", "table",
                        f"prod_db.{fake.word()}_{random.choice(['users','orders','accounts','logs'])}")
            for _ in range(n)]


def generate_warehouse_assets(n=8):
    return [make_asset("Data-Warehouse (Snowflake-style)", "table",
                        f"warehouse.analytics.{fake.word()}_{random.choice(['fact','dim','summary'])}")
            for _ in range(n)]


def generate_saas_assets(n=6):
    return [make_asset("SaaS (Salesforce-style)", "object",
                        f"Salesforce/{random.choice(['Contacts','Opportunities','Cases','Leads','Accounts'])}_{fake.word()}")
            for _ in range(n)]


# ---------------------------------------------------------------------------
# CLASSIFICATION PIPELINE
# ---------------------------------------------------------------------------
def classify_asset(asset):
    findings = {}
    for field in asset["fields"]:
        text = f"{field['field_name']} {field['sample_value']}"
        for dtype, patterns in COMPILED_PATTERNS.items():
            for pattern, base_conf in patterns:
                if pattern.search(text):
                    conf = round(min(0.99, base_conf + random.uniform(-0.03, 0.05)), 2)
                    if dtype not in findings or conf > findings[dtype]:
                        findings[dtype] = conf
    return findings


# ---------------------------------------------------------------------------
# RISK SCORING ENGINE
# ---------------------------------------------------------------------------
def compute_risk(asset):
    sens = max([SENSITIVITY_WEIGHT.get(dt, 0) * conf for dt, conf in asset["data_types"].items()], default=0)
    perm = PERMISSION_WEIGHT[asset["permission"]]
    staleness = min(20, asset["last_accessed_days"] / 20)
    encryption_penalty = 0 if asset["encrypted"] else 15
    score = max(0, min(100, round(sens + perm + staleness + encryption_penalty)))
    if score >= 75:
        cat = "Critical"
    elif score >= 55:
        cat = "High"
    elif score >= 30:
        cat = "Medium"
    else:
        cat = "Low"
    return score, cat


def rescan_all():
    st.session_state.scan_count += 1
    for a in st.session_state.inventory:
        a["last_accessed_days"] += random.randint(0, 15)
        if random.random() < 0.08:
            a["permission"] = random.choices(PERMISSIONS, weights=[50, 20, 15, 15])[0]
        if random.random() < 0.05:
            a["encrypted"] = not a["encrypted"]
        score, _ = compute_risk(a)
        a["risk_history"].append({"scan": st.session_state.scan_count, "score": score})


# ---------------------------------------------------------------------------
# GRAPH MODEL: asset -CONTAINS-> data-type, asset -ACCESSIBLE_BY-> identity,
#              asset -REPLICATED_TO-> asset
# ---------------------------------------------------------------------------
def build_graph(inventory):
    G = nx.Graph()
    for a in inventory:
        G.add_node(a["asset_id"], label=a["name"], kind="asset", source=a["source"])
        for dt in a["data_types"]:
            G.add_node(dt, kind="datatype", label=dt)
            G.add_edge(a["asset_id"], dt, relation="CONTAINS")
        for ident in a["accessible_by"]:
            G.add_node(ident, kind="identity", label=ident)
            G.add_edge(a["asset_id"], ident, relation="ACCESSIBLE_BY")
    asset_ids = [a["asset_id"] for a in inventory]
    for _ in range(max(1, len(inventory) // 3)):
        a1, a2 = random.sample(asset_ids, 2)
        G.add_edge(a1, a2, relation="REPLICATED_TO")
    return G


def plot_graph(G):
    pos = nx.spring_layout(G, seed=42, k=0.6)
    edge_x, edge_y = [], []
    for u, v in G.edges():
        x0, y0 = pos[u]
        x1, y1 = pos[v]
        edge_x += [x0, x1, None]
        edge_y += [y0, y1, None]
    edge_trace = go.Scatter(x=edge_x, y=edge_y, line=dict(width=0.5, color="#888"),
                             hoverinfo="none", mode="lines")

    color_map = {"asset": "#1f77b4", "datatype": "#d62728", "identity": "#2ca02c"}
    node_x, node_y, node_color, node_text, node_size = [], [], [], [], []
    for n, data in G.nodes(data=True):
        x, y = pos[n]
        node_x.append(x)
        node_y.append(y)
        kind = data.get("kind", "asset")
        node_color.append(color_map.get(kind, "#999"))
        node_size.append(14 if kind == "datatype" else 9)
        node_text.append(f"{data.get('label', n)} ({kind})")

    node_trace = go.Scatter(
        x=node_x, y=node_y, mode="markers", hoverinfo="text", text=node_text,
        marker=dict(color=node_color, size=node_size, line=dict(width=1, color="#fff")),
    )
    fig = go.Figure(data=[edge_trace, node_trace])
    fig.update_layout(
        showlegend=False, margin=dict(l=0, r=0, t=0, b=0), height=600,
        xaxis=dict(showgrid=False, zeroline=False, visible=False),
        yaxis=dict(showgrid=False, zeroline=False, visible=False),
    )
    return fig


# ---------------------------------------------------------------------------
# NL SEARCH — rule-based NL-to-query translator (offline fallback / primary,
# since no LLM API key is used in this deployment)
# ---------------------------------------------------------------------------
def nl_to_filter(query):
    q = query.lower()
    dtype_filter = [
        dt for dt in DATA_TYPES
        if dt.lower() in q
        or (dt == "PII" and "personal" in q)
        or (dt == "PHI" and ("health" in q or "medical" in q))
        or (dt == "CREDENTIALS" and any(k in q for k in ["secret", "credential", "password", "key"]))
    ]
    perm_filter = []
    if "public" in q:
        perm_filter.append("public")
    if "contractor" in q:
        perm_filter.append("contractor")
    if any(k in q for k in ["third", "3rd", "external", "vendor"]):
        perm_filter.append("3rd-party")
    if "internal" in q and "external" not in q:
        perm_filter.append("internal")
    unencrypted_only = "unencrypted" in q or "not encrypted" in q or "no encryption" in q
    return dtype_filter, perm_filter, unencrypted_only


def run_nl_query(query, inventory):
    dtype_filter, perm_filter, unenc = nl_to_filter(query)
    results = []
    for a in inventory:
        if dtype_filter and not any(dt in a["data_types"] for dt in dtype_filter):
            continue
        if perm_filter and a["permission"] not in perm_filter:
            continue
        if unenc and a["encrypted"]:
            continue
        results.append(a)
    return results, dtype_filter, perm_filter, unenc


# ---------------------------------------------------------------------------
# REMEDIATION WORKFLOW
# ---------------------------------------------------------------------------
def suggest_remediation(asset):
    actions = []
    if asset["permission"] == "public":
        actions.append("Revoke public access")
    if "CREDENTIALS" in asset["data_types"] and not asset["rotated"]:
        actions.append("Rotate exposed secret")
    if asset["last_accessed_days"] > 180 and not asset["archived"]:
        actions.append("Archive stale asset")
    if not asset["encrypted"]:
        actions.append("Enable encryption at rest")
    if not actions:
        actions.append("Monitor (no immediate action required)")
    return actions


def apply_remediation(asset, action, user_role):
    if action == "Revoke public access":
        asset["permission"] = "internal"
    elif action == "Rotate exposed secret":
        asset["rotated"] = True
    elif action == "Archive stale asset":
        asset["archived"] = True
        asset["last_accessed_days"] = 0
    elif action == "Enable encryption at rest":
        asset["encrypted"] = True
    st.session_state.audit_log.append({
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "user_role": user_role,
        "action": action,
        "asset_id": asset["asset_id"],
        "asset_name": asset["name"],
    })


# ---------------------------------------------------------------------------
# SESSION STATE INITIALIZATION
# ---------------------------------------------------------------------------
if "inventory" not in st.session_state:
    inv = (generate_s3_assets() + generate_sql_assets()
           + generate_warehouse_assets() + generate_saas_assets())
    for a in inv:
        a["data_types"] = classify_asset(a)
    st.session_state.inventory = inv
    st.session_state.scan_count = 0
    st.session_state.audit_log = []
    rescan_all()  # populate scan #1 history point

if "role" not in st.session_state:
    st.session_state.role = "Security Analyst"

inventory = st.session_state.inventory
for a in inventory:
    a["score"], a["category"] = compute_risk(a)

# ---------------------------------------------------------------------------
# SIDEBAR — RBAC + controls
# ---------------------------------------------------------------------------
st.sidebar.title("🛡️ DataSentry")
st.sidebar.caption("AI-Powered DSPM — offline demo, synthetic data only")
st.session_state.role = st.sidebar.selectbox("Logged in as", ROLES, index=ROLES.index(st.session_state.role))
can_act = st.session_state.role in ["Admin", "Security Analyst"]
if not can_act:
    st.sidebar.info("Read-only role — remediation actions are disabled.")

if st.sidebar.button("🔄 Re-scan all connectors"):
    rescan_all()
    st.rerun()

st.sidebar.metric("Assets discovered", len(inventory))
st.sidebar.metric("Critical risk assets", sum(1 for a in inventory if a["category"] == "Critical"))
st.sidebar.metric("Unencrypted assets", sum(1 for a in inventory if not a["encrypted"]))

source_filter = st.sidebar.multiselect(
    "Filter by source", sorted(set(a["source"] for a in inventory)),
    default=sorted(set(a["source"] for a in inventory)),
)
filtered = [a for a in inventory if a["source"] in source_filter]

# ---------------------------------------------------------------------------
# MAIN
# ---------------------------------------------------------------------------
st.title("DataSentry — Data Security Posture Management")
st.caption("Discovery → Classification → Graph Risk Model → Remediation, running entirely offline on synthetic data.")

tabs = st.tabs([
    "📦 Inventory & Graph", "🚨 Risk Queue", "📋 Compliance",
    "🔎 NL Search", "🛠️ Remediation", "📜 Audit Log", "📐 Architecture",
])

# --- Inventory & Graph ---
with tabs[0]:
    col1, col2 = st.columns([2, 1])
    with col1:
        st.subheader("Data flow / lineage graph")
        G = build_graph(filtered)
        st.plotly_chart(plot_graph(G), use_container_width=True)
        st.caption("🔵 asset  🔴 data type  🟢 identity/role — edges: CONTAINS / ACCESSIBLE_BY / REPLICATED_TO")
    with col2:
        st.subheader("Inventory")
        df = pd.DataFrame([{
            "Asset": a["name"], "Source": a["source"], "Types": ", ".join(a["data_types"]) or "—",
            "Permission": a["permission"], "Encrypted": a["encrypted"], "Score": a["score"],
        } for a in filtered])
        st.dataframe(df, use_container_width=True, height=560)

# --- Risk Queue ---
with tabs[1]:
    st.subheader("Prioritized risk queue")
    top_n = st.slider("Show top N exposed assets", 5, max(5, len(filtered)), min(10, len(filtered)))
    ranked = sorted(filtered, key=lambda a: a["score"], reverse=True)[:top_n]
    for a in ranked:
        with st.expander(f"[{a['category']}] {a['name']}  —  score {a['score']}/100"):
            c1, c2 = st.columns([1, 1])
            with c1:
                st.write(f"**Source:** {a['source']}")
                st.write(f"**Permission:** {a['permission']}  |  **Encrypted:** {a['encrypted']}")
                st.write(f"**Last accessed:** {a['last_accessed_days']} days ago")
                st.write("**Data types found:**")
                for dt, conf in a["data_types"].items():
                    st.write(f"- {dt} (confidence {conf})")
            with c2:
                hist = pd.DataFrame(a["risk_history"])
                if not hist.empty:
                    st.line_chart(hist.set_index("scan")["score"])
                    st.caption("Risk score trend across re-scans")

# --- Compliance ---
with tabs[2]:
    st.subheader("Compliance violations (exposed sensitive data)")
    rows = []
    for a in filtered:
        for dt in a["data_types"]:
            exposed = a["permission"] in ["public", "3rd-party"] or not a["encrypted"]
            if exposed:
                for reg, article in COMPLIANCE_MAP.get(dt, []):
                    rows.append({
                        "Asset": a["name"], "Source": a["source"], "Data type": dt,
                        "Regulation": reg, "Article": article,
                        "Reason": f"permission={a['permission']}, encrypted={a['encrypted']}",
                    })
    if rows:
        st.dataframe(pd.DataFrame(rows), use_container_width=True)
    else:
        st.success("No compliance violations detected in the current filter.")

# --- NL Search ---
with tabs[3]:
    st.subheader("Ask a question about your data")
    st.caption("Offline rule-based NL-to-query translator — no external LLM API is called in this deployment.")
    query = st.text_input("e.g. \"which PII is accessible by external contractors\"", "")
    if query:
        results, dtype_f, perm_f, unenc = run_nl_query(query, filtered)
        st.write(f"Parsed filters → data types: `{dtype_f or 'any'}`, permissions: `{perm_f or 'any'}`, unencrypted only: `{unenc}`")
        if results:
            st.dataframe(pd.DataFrame([{
                "Asset": a["name"], "Source": a["source"], "Types": ", ".join(a["data_types"]),
                "Permission": a["permission"], "Encrypted": a["encrypted"], "Score": a["score"],
            } for a in results]), use_container_width=True)
        else:
            st.info("No assets matched — try rephrasing (mention a data type, permission level, or 'unencrypted').")

# --- Remediation ---
with tabs[4]:
    st.subheader("Auto-remediation workflow")
    flagged = [a for a in filtered if a["category"] in ["Critical", "High"]]
    if not flagged:
        st.success("No Critical/High risk assets in the current filter.")
    for a in flagged:
        actions = suggest_remediation(a)
        with st.expander(f"[{a['category']}] {a['name']} — score {a['score']}"):
            for action in actions:
                cols = st.columns([3, 1])
                cols[0].write(f"Suggested: **{action}**")
                if action != "Monitor (no immediate action required)":
                    btn = cols[1].button("Approve & Execute", key=f"{a['asset_id']}-{action}", disabled=not can_act)
                    if btn:
                        apply_remediation(a, action, st.session_state.role)
                        st.success(f"Executed: {action} on {a['name']}")
                        st.rerun()

# --- Audit Log ---
with tabs[5]:
    st.subheader("Audit log")
    if st.session_state.audit_log:
        st.dataframe(pd.DataFrame(st.session_state.audit_log)[::-1], use_container_width=True)
    else:
        st.info("No remediation actions taken yet.")

# --- Architecture / Threat Model / README ---
with tabs[6]:
    st.markdown("""
### Architecture ┌────────────┐ ┌──────────────┐ ┌───────────────────┐ ┌──────────────┐
│ Mock │→ │ Classification│→ │ Graph Data Model │→ │ Risk Engine │
│ Connectors │ │ (regex + │ │ (NetworkX: asset, │ │ (sensitivity +│
│ S3 / SQL / │ │ simulated NER)│ │ datatype, identity │ │ permission + │
│ Warehouse / │ │ │ │ nodes; CONTAINS / │ │ staleness + │
│ SaaS │ │ │ │ ACCESSIBLE_BY / │ │ encryption) │
└────────────┘ └──────────────┘ │ REPLICATED_TO edges)│ └──────┬───────┘
└────────────────────┘ │
▼
┌───────────────────────────┐ ┌────────────────────┐
│ Remediation Workflow │←─│ Risk Queue / │
│ (suggest → human approval → │ │ Compliance / NL │
│ simulated execution) + audit│ │ Search dashboard │
│ log │ └────────────────────┘
└───────────────────────────┘### Threat model
- **Assets in scope:** synthetic buckets, DB tables, warehouse tables, and SaaS objects; each carries simulated sensitive fields.
- **Primary risks modeled:** overly broad permissions (public/3rd-party/contractor), unencrypted storage, stale/unmonitored data, and leaked credentials/secrets.
- **Out of scope for this demo:** real network exfiltration paths, live IAM enumeration, and any connection to production systems — everything here is simulated and in-memory.
- **Platform-level controls:** RBAC (Admin / Security Analyst / Auditor Read-Only) gates who can execute remediation; every action is written to an immutable-in-session audit log.

### Data flow
1. Mock connectors generate synthetic assets with sample fields.
2. Each field is scanned by the regex/pattern classification layer (standing in for a Presidio + transformer-NER pipeline) to assign PII/PCI/PHI/CREDENTIALS/PROPRIETARY labels with confidence scores.
3. Assets, data types, and identities are added to a graph model with typed edges.
4. The risk engine scores each asset from sensitivity, permission breadth, staleness, and encryption status, and stores score history across re-scans.
5. The dashboard surfaces the graph, a prioritized risk queue, compliance mappings, and an NL search box; flagged risks generate remediation suggestions that require explicit human approval before being "executed" against the mock connectors.

### Running the demo
```bash
pip install -r requirements.txt
streamlit run app.py
```
No API keys or paid services are required — data is regenerated with a fixed random seed on first load and lives only in Streamlit session state. All PII/PCI/PHI/credential values are synthetic (Faker-generated or hardcoded placeholders) and never represent real individuals.
""")