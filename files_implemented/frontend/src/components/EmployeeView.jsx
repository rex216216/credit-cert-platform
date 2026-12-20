import React, { useState, useEffect } from "react";
import { api, STATUS_COLORS } from "../apiClient";

const LEVELS = ["AAA", "AA", "A", "BBB", "BB", "B", "CCC"];

export default function EmployeeView() {
  const [apps, setApps] = useState([]);
  const [selected, setSelected] = useState(null);
  const [docs, setDocs] = useState([]);
  const [decision, setDecision] = useState("SCORE");
  const [level, setLevel] = useState("A");
  const [notes, setNotes] = useState("");
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function refresh() {
    try {
      const r = await api("/v1/applications/status");
      setApps(r.applications || []);
    } catch (e) { setError(e.message); }
  }
  useEffect(() => { refresh(); }, []);

  useEffect(() => {
    if (!selected) { setDocs([]); return; }
    api(`/v1/documents?application_id=${selected.application_id}`)
      .then(r => setDocs(r.documents || []))
      .catch(e => { setDocs([]); setError(e.message); });
  }, [selected]);

  async function submitRecommendation() {
    if (!selected) return;
    setLoading(true); setError("");
    try {
      const body = {
        application_id: selected.application_id,
        decision,
        notes,
      };
      if (decision === "SCORE") body.credibility_level = level;
      const r = await api("/v1/employee/score", { method: "POST", body });
      setStatus(`Submitted ${selected.application_id}: ${decision} → ${r.status}`);
      setSelected(null); setNotes(""); setDocs([]);
      setDecision("SCORE"); setLevel("A");
      refresh();
    } catch (e) { setError(e.message); }
    setLoading(false);
  }

  const canScore = docs.length > 0;
  const canSubmit = decision === "SCORE"
    ? (!!level && canScore)
    : (!!notes.trim() && canScore);

  return (
    <div style={{ maxWidth: 900 }}>
      <h2>Employee Review</h2>
      <p style={{ color: "#666" }}>
        Applications awaiting your review. Open uploaded documents, then either
        assign a credibility level <b>or</b> recommend rejection. The reviewer
        still makes the final call either way.
      </p>

      <button onClick={refresh} disabled={loading} style={{ marginBottom: 8 }}>Refresh</button>

      <h3>Pending Review ({apps.length})</h3>
      {apps.length === 0 && <p style={{ color: "#999" }}>No applications pending.</p>}

      {apps.map(a => (
        <div key={a.application_id}
          style={{ padding: 12, margin: "8px 0", border: "1px solid #ddd",
                   background: selected?.application_id === a.application_id ? "#eff6ff" : "white" }}>
          <p><b>{a.application_id}</b> — Company: {a.company_id}</p>
          <p>Status: <span style={{ color: STATUS_COLORS[a.status] }}>{a.status}</span></p>
          <button onClick={() => setSelected(a)}>Review documents</button>
        </div>
      ))}

      {selected && (
        <div style={{ marginTop: 16, padding: 16, border: "1px solid #3b82f6" }}>
          <h3>Reviewing: {selected.application_id}</h3>
          <p>Company: {selected.company_id}</p>

          <h4>Uploaded Documents ({docs.length})</h4>
          {docs.length === 0 ? (
            <p style={{ color: "#999" }}>No documents uploaded — cannot submit yet.</p>
          ) : (
            docs.map(d => (
              <div key={d.filename} style={{ marginBottom: 8 }}>
                <a href={d.url} target="_blank" rel="noreferrer">{d.filename}</a>
                {" "}
                <span style={{ color: "#888" }}>({Math.round(d.size / 1024)} KB)</span>
              </div>
            ))
          )}

          <div style={{ marginTop: 16, paddingTop: 16, borderTop: "1px solid #eee" }}>
            <label>Recommendation:</label>
            <select value={decision} onChange={e => setDecision(e.target.value)}
              style={{ marginLeft: 8 }}>
              <option value="SCORE">SCORE — assign credibility level</option>
              <option value="REJECT">REJECT — recommend rejection (reviewer decides)</option>
            </select>

            {decision === "SCORE" && (
              <div style={{ marginTop: 8 }}>
                <label>Credibility Level:</label>
                <select value={level} onChange={e => setLevel(e.target.value)}
                  style={{ marginLeft: 8 }}>
                  {LEVELS.map(l => <option key={l}>{l}</option>)}
                </select>
              </div>
            )}

            <div style={{ marginTop: 8 }}>
              <label>{decision === "REJECT" ? "Reason (required):" : "Notes:"}</label><br />
              <textarea value={notes} onChange={e => setNotes(e.target.value)}
                rows={3} style={{ width: "100%" }}
                placeholder={decision === "REJECT"
                  ? "Why should this be rejected? (insufficient data, not accepted, etc.)"
                  : "Review notes..."} />
            </div>

            <button onClick={submitRecommendation} disabled={loading || !canSubmit}
              style={{ marginTop: 8, background: "#3b82f6", color: "white",
                       padding: "8px 16px" }}
              title={!canScore ? "Open documents first — none uploaded" : ""}>
              Submit {decision === "REJECT" ? "Reject Recommendation" : "Score"} to Reviewer
            </button>
          </div>
        </div>
      )}

      {status && <p style={{ color: "#10b981" }}>{status}</p>}
      {error && <p style={{ color: "#ef4444" }}>Error: {error}</p>}
    </div>
  );
}
