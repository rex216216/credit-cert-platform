import React, { useState, useEffect } from "react";
import { api, STATUS_COLORS } from "../apiClient";

const LEVELS = ["AAA", "AA", "A", "BBB", "BB", "B", "CCC"];

export default function ReviewerView() {
  const [apps, setApps] = useState([]);
  const [selected, setSelected] = useState(null);
  const [scoring, setScoring] = useState(null);
  const [documents, setDocuments] = useState([]);
  const [decision, setDecision] = useState("APPROVED");
  const [overrideLevel, setOverrideLevel] = useState("A");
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

  async function loadAuditData(app) {
    setSelected(app);
    setScoring(null);
    setDocuments([]);
    setError("");
    try {
      const [docRes, scoreRes] = await Promise.all([
        api(`/v1/documents?application_id=${app.application_id}`),
        api(`/v1/scoring?application_id=${app.application_id}`),
      ]);
      setDocuments(docRes.documents || []);
      setScoring(scoreRes.scoring || null);
    } catch (e) {
      setError(e.message);
    }
  }

  async function submitDecision() {
    if (!selected) return;
    setLoading(true); setError("");
    try {
      const body = {
        application_id: selected.application_id,
        decision,
        notes,
      };
      // If approving against a REJECT recommendation, send override level
      if (decision === "APPROVED" && scoring?.recommendation === "REJECT" && !scoring?.credibility_level) {
        body.credibility_level = overrideLevel;
      }
      const r = await api("/v1/reviewer/decide", { method: "POST", body });
      setStatus(`Decision on ${selected.application_id}: ${decision} → ${r.status}`);
      setSelected(null);
      setScoring(null);
      setDocuments([]);
      setNotes("");
      refresh();
    } catch (e) { setError(e.message); }
    setLoading(false);
  }

  const approveBlocked = decision === "APPROVED" && !scoring;
  const employeeRejected = scoring?.recommendation === "REJECT" && !scoring?.credibility_level;
  const needsOverride = decision === "APPROVED" && employeeRejected;

  return (
    <div style={{ maxWidth: 800 }}>
      <h2>Reviewer Decision</h2>
      <p style={{ color: "#666" }}>
        Audit the Employee's score (or reject recommendation) and make the final call.
        <b> Approve</b> triggers certificate issuance (KMS GenerateMac).
      </p>

      <button onClick={refresh} disabled={loading} style={{ marginBottom: 8 }}>Refresh</button>

      <h3>Awaiting Final Decision ({apps.length})</h3>
      {apps.length === 0 && <p style={{ color: "#999" }}>No applications pending.</p>}

      {apps.map(a => (
        <div key={a.application_id}
          style={{ padding: 12, margin: "8px 0", border: "1px solid #ddd",
                   background: selected?.application_id === a.application_id ? "#faf5ff" : "white" }}>
          <p><b>{a.application_id}</b> — Company: {a.company_id}</p>
          <p>Status: <span style={{ color: STATUS_COLORS[a.status] }}>{a.status}</span></p>
          <button onClick={() => loadAuditData(a)}>Review</button>
        </div>
      ))}

      {selected && (
        <div style={{ marginTop: 16, padding: 16, border: "1px solid #8b5cf6" }}>
          <h3>Decision: {selected.application_id}</h3>
          <p>Company: {selected.company_id}</p>

          <h4>Employee Scoring</h4>
          {scoring ? (
            <div style={{
              background: employeeRejected ? "#fef2f2" : "#f9fafb",
              padding: 12, marginBottom: 12,
              border: employeeRejected ? "1px solid #fecaca" : "none",
            }}>
              <p><b>Recommendation:</b>{" "}
                {scoring.recommendation === "REJECT" ? (
                  <span style={{ color: "#ef4444", fontWeight: "bold" }}>REJECT</span>
                ) : (scoring.recommendation || "SCORE")}
              </p>
              {scoring.credibility_level && (
                <p><b>Credibility level:</b> {scoring.credibility_level}</p>
              )}
              <p><b>Notes:</b> {scoring.notes || "—"}</p>
              <p><b>Scored at:</b> {scoring.scored_at?.slice(0, 19) || "—"}</p>
            </div>
          ) : (
            <p style={{ color: "#999" }}>No scoring record found.</p>
          )}

          <h4>Uploaded Documents ({documents.length})</h4>
          {documents.length === 0 ? (
            <p style={{ color: "#999" }}>No documents uploaded.</p>
          ) : (
            documents.map(d => (
              <div key={d.filename} style={{ marginBottom: 8 }}>
                <a href={d.url} target="_blank" rel="noreferrer">{d.filename}</a>
                {" "}
                <span style={{ color: "#888" }}>({d.size} bytes)</span>
              </div>
            ))
          )}

          <label>Decision:</label>
          <select value={decision} onChange={e => setDecision(e.target.value)}
            style={{ marginLeft: 8 }}>
            <option value="APPROVED">APPROVED — issue certificate</option>
            <option value="NEEDS_REVISION">NEEDS_REVISION — return to SME</option>
            <option value="REJECTED">REJECTED — close application</option>
          </select>

          {needsOverride && (
            <div style={{
              marginTop: 8, padding: 12, background: "#fff7ed",
              border: "1px solid #fdba74",
            }}>
              <label>Employee recommended <b>REJECT</b>. To approve, set the credibility level:</label>
              <select value={overrideLevel} onChange={e => setOverrideLevel(e.target.value)}
                style={{ marginLeft: 8 }}>
                {LEVELS.map(l => <option key={l}>{l}</option>)}
              </select>
            </div>
          )}

          <div style={{ marginTop: 8 }}>
            <label>Notes:</label><br />
            <textarea value={notes} onChange={e => setNotes(e.target.value)}
              rows={3} style={{ width: "100%" }} placeholder="Decision rationale..." />
          </div>

          <button onClick={submitDecision} disabled={loading || approveBlocked}
            style={{ marginTop: 8, background: "#8b5cf6", color: "white",
                     padding: "8px 16px" }}
            title={approveBlocked ? "Employee scoring required before approval" : ""}>
            Submit Final Decision
          </button>
          {approveBlocked && (
            <p style={{ color: "#f59e0b", fontSize: 14, marginTop: 8 }}>
              Cannot approve — employee scoring record is missing.
            </p>
          )}
        </div>
      )}

      {status && <p style={{ color: "#10b981" }}>{status}</p>}
      {error && <p style={{ color: "#ef4444" }}>Error: {error}</p>}
    </div>
  );
}
