import React, { useState, useEffect, useCallback } from "react";
import { api, STATUS_COLORS } from "../apiClient";

export default function SMEView() {
  const [apps, setApps] = useState([]);
  const [appId, setAppId] = useState(null);
  const [file, setFile] = useState(null);
  const [uploadedApps, setUploadedApps] = useState(new Set());
  const [docs, setDocs] = useState([]);
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [pollCount, setPollCount] = useState(0);

  const refresh = useCallback(async () => {
    try {
      const r = await api("/v1/applications/status");
      setApps(r.applications || []);
    } catch (e) { setError(e.message); }
  }, []);

  useEffect(() => { refresh(); }, [refresh]);

  // Poll while any APPROVED app is waiting for async certificate generation
  useEffect(() => {
    const waiting = apps.some(
      a => a.status === "APPROVED" && !a.presigned_url
    );
    if (!waiting) {
      setPollCount(0);
      return undefined;
    }
    const id = setInterval(() => {
      setPollCount(c => c + 1);
      refresh();
    }, 3000);
    return () => clearInterval(id);
  }, [apps, refresh]);

  // Fetch documents whenever the selected app changes — so the SME sees their
  // own uploaded files in DRAFT, NEEDS_REVISION, REJECTED, etc., not just
  // during the initial upload.
  useEffect(() => {
    if (!appId) { setDocs([]); return; }
    api(`/v1/documents?application_id=${encodeURIComponent(appId)}`)
      .then(r => {
        const list = r.documents || [];
        setDocs(list);
        if (list.length > 0) {
          setUploadedApps(prev => new Set(prev).add(appId));
        }
      })
      .catch(() => setDocs([]));
  }, [appId, apps]);

  function selectApp(id) {
    setAppId(id);
    setFile(null);
    setError("");
    const app = apps.find(a => a.application_id === id);
    setStatus(app ? `Selected ${id} — status: ${app.status}` : `Selected ${id}`);
  }

  async function createApp() {
    setLoading(true); setError("");
    try {
      const r = await api("/v1/applications", { method: "POST", body: {} });
      setAppId(r.application_id);
      setStatus(`Created ${r.application_id} — status: ${r.status}`);
      await refresh();
    } catch (e) { setError(e.message); }
    setLoading(false);
  }

  async function uploadFile() {
    if (!file || !appId) return;
    setLoading(true); setError("");
    try {
      const r = await api("/v1/upload", {
        method: "PUT",
        body: { application_id: appId, filename: file.name },
      });
      const s3res = await fetch(r.upload_url, {
        method: "PUT",
        headers: { "Content-Type": "application/pdf" },
        body: file,
      });
      if (!s3res.ok) {
        const body = await s3res.text();
        throw new Error(`S3 upload failed (${s3res.status}): ${body || s3res.statusText}`);
      }
      setUploadedApps(prev => new Set(prev).add(appId));
      setStatus(`Uploaded ${file.name}`);
    } catch (e) {
      const msg = e.message || String(e);
      if (msg.includes("409") || msg.includes("locked")) {
        setError("Upload rejected — application is locked. Select a DRAFT application.");
      } else if (msg.includes("403")) {
        setError("Upload forbidden — check you are logged in as the SME user.");
      } else {
        setError(msg);
      }
    }
    setLoading(false);
  }

  async function submitApply() {
    if (!appId) return;
    setLoading(true); setError("");
    try {
      const r = await api("/v1/apply", {
        method: "POST", body: { application_id: appId },
      });
      setStatus(`Submitted — status: ${r.status}`);
      await refresh();
    } catch (e) { setError(e.message); }
    setLoading(false);
  }

  const current = apps.find(a => a.application_id === appId);
  const hasUpload = appId && uploadedApps.has(appId);

  return (
    <div style={{ maxWidth: 700 }}>
      <p style={{ color: "#666" }}>
        Create an application, upload trade documents (PDF), then submit for review.
        Once submitted, uploads are locked.
      </p>

      <button onClick={createApp} disabled={loading}>+ New Application</button>
      <button onClick={refresh} disabled={loading} style={{ marginLeft: 8 }}>Refresh</button>

      {appId && (
        <div style={{ marginTop: 16, padding: 16, border: "1px solid #ddd" }}>
          <p><b>Application:</b> {appId}</p>
          <p><b>Status:</b>{" "}
            <span style={{ color: STATUS_COLORS[current?.status] || "#666" }}>
              {current?.status || "—"}
            </span>
          </p>

          {current?.reviewer_notes && (current.status === "DRAFT" || current.status === "REJECTED") && (
            <div style={{
              marginTop: 8, padding: 12,
              background: current.status === "REJECTED" ? "#fef2f2" : "#fff7ed",
              border: current.status === "REJECTED" ? "1px solid #fecaca" : "1px solid #fdba74",
            }}>
              <b>Reviewer feedback{current.status === "DRAFT" ? " (revision requested)" : " (rejection reason)"}:</b>
              <p style={{ margin: "4px 0 0" }}>{current.reviewer_notes}</p>
            </div>
          )}

          {current?.employee_notes && current.status === "DRAFT" && (
            <div style={{
              marginTop: 8, padding: 12,
              background: "#f9fafb", border: "1px solid #e5e7eb",
            }}>
              <b>Employee notes:</b>
              <p style={{ margin: "4px 0 0" }}>{current.employee_notes}</p>
            </div>
          )}

          <h4 style={{ marginTop: 16 }}>Uploaded Documents ({docs.length})</h4>
          {docs.length === 0 ? (
            <p style={{ color: "#999" }}>No documents uploaded.</p>
          ) : (
            docs.map(d => (
              <div key={d.filename} style={{ marginBottom: 8 }}>
                <a href={d.url} target="_blank" rel="noreferrer">{d.filename}</a>
                {" "}
                <span style={{ color: "#888" }}>({Math.round(d.size / 1024)} KB)</span>
              </div>
            ))
          )}

          {current?.status === "APPROVED" && !current?.presigned_url && (
            <div style={{ marginTop: 8 }}>
              <p style={{ color: "#f59e0b", margin: 0 }}>
                Generating certificate… (auto-refreshing every few seconds)
              </p>
              {current?.updated_at && (
                <p style={{ color: "#888", fontSize: 13, margin: "4px 0 0" }}>
                  Last updated: {current.updated_at.slice(0, 19)} UTC
                </p>
              )}
              {pollCount >= 40 && (
                <p style={{ color: "#b45309", fontSize: 13, marginTop: 8 }}>
                  Still generating after ~2 minutes. Check CloudWatch logs for
                  <code> credit-cert-result-dev</code> and <code>credit-cert-issue-dev</code>,
                  or contact an operator to retry issuance.
                </p>
              )}
            </div>
          )}

          {current?.status === "ISSUANCE_FAILED" && (
            <p style={{ color: "#ef4444", marginTop: 8 }}>
              Certificate generation failed. Contact support or re-submit after revision.
              {current.issuance_error && ` (${current.issuance_error})`}
            </p>
          )}

          {current?.presigned_url && (
            <p style={{ marginTop: 8 }}>
              <a href={current.presigned_url} target="_blank" rel="noreferrer"
                style={{ color: "#3b82f6" }}>
                Download Result ZIP
              </a>
            </p>
          )}

          <input type="file" accept=".pdf,application/pdf"
            onChange={e => setFile(e.target.files[0])} />
          <button onClick={uploadFile}
            disabled={loading || !file || current?.status !== "DRAFT"}
            style={{ marginLeft: 8 }}>Upload</button>

          <div style={{ marginTop: 12 }}>
            <button onClick={submitApply}
              disabled={loading || current?.status !== "DRAFT" || !hasUpload}
              style={{ background: "#3b82f6", color: "white", padding: "8px 16px" }}
              title={!hasUpload ? "Upload at least one PDF first" : ""}>
              Submit Application
            </button>
            {current?.status === "DRAFT" && !hasUpload && (
              <span style={{ marginLeft: 8, color: "#888", fontSize: 14 }}>
                Upload a PDF before submitting
              </span>
            )}
          </div>
        </div>
      )}

      <h3>My Applications</h3>
      {apps.length === 0 && (
        <p style={{ color: "#999" }}>
          No applications yet — click <b>+ New Application</b> to start.
        </p>
      )}
      {apps.length > 0 && (
        <p style={{ color: "#888", fontSize: 14 }}>Click a row to select it for upload.</p>
      )}
      <table style={{ width: "100%", borderCollapse: "collapse", marginTop: 8 }}>
        <thead>
          <tr style={{ textAlign: "left", borderBottom: "2px solid #ccc" }}>
            <th style={{ padding: 6 }}>Application ID</th>
            <th>Status</th>
            <th>Created</th>
            <th>Result</th>
          </tr>
        </thead>
        <tbody>
          {apps.map(a => (
            <tr key={a.application_id}
              onClick={() => selectApp(a.application_id)}
              style={{
                borderBottom: "1px solid #eee",
                cursor: "pointer",
                background: appId === a.application_id ? "#eff6ff" : "white",
              }}>
              <td style={{ padding: 6 }}>{a.application_id}</td>
              <td>
                <span style={{ color: STATUS_COLORS[a.status] }}>{a.status}</span>
                {a.status === "APPROVED" && !a.presigned_url && (
                  <span style={{ color: "#f59e0b", fontSize: 12 }}> (generating…)</span>
                )}
              </td>
              <td>{a.created_at?.slice(0, 19)}</td>
              <td>
                {a.presigned_url ? (
                  <a href={a.presigned_url} target="_blank" rel="noreferrer"
                    onClick={e => e.stopPropagation()}>Download</a>
                ) : a.status === "APPROVED" ? (
                  <span style={{ color: "#f59e0b" }}>Pending</span>
                ) : "—"}
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      {status && <p style={{ color: "#10b981" }}>{status}</p>}
      {error && <p style={{ color: "#ef4444" }}>Error: {error}</p>}
    </div>
  );
}
