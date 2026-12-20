import React, { useState } from "react";
import { verifyCertificate } from "../apiClient";

async function extractFromZip(file) {
  const JSZip = (await import("jszip")).default;
  const zip = await JSZip.loadAsync(file);

  // Certificate comes from Result.json; the tag lives separately in Result.txt.
  const jsonEntry = zip.file("Result.json")
    || Object.values(zip.files).find(f => !f.dir && /Result\.json$/i.test(f.name));
  if (!jsonEntry) throw new Error("Result.json not found in ZIP");
  const data = JSON.parse(await jsonEntry.async("text"));
  if (!data.certificate) {
    throw new Error("Result.json must contain a certificate field");
  }

  const txtEntry = zip.file("Result.txt")
    || Object.values(zip.files).find(f => !f.dir && /Result\.txt$/i.test(f.name));
  if (!txtEntry) throw new Error("Result.txt not found in ZIP");
  const tag = (await txtEntry.async("text")).trim();
  if (!tag) throw new Error("Result.txt is empty (no tag)");

  return { certificate: data.certificate, tag };
}

export default function BankView() {
  const [cert, setCert] = useState("");
  const [tag, setTag] = useState("");
  const [result, setResult] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function verify() {
    if (!cert || !tag) return;
    setLoading(true); setError(""); setResult("");
    try {
      const r = await verifyCertificate(cert, tag);
      setResult(r.valid ? "✅ VALID — certificate is authentic" : "❌ INVALID");
    } catch (e) { setError(e.message); }
    setLoading(false);
  }

  async function handleZipUpload(e) {
    const file = e.target.files?.[0];
    if (!file) return;
    setLoading(true); setError(""); setResult("");
    try {
      const { certificate, tag: certTag } = await extractFromZip(file);
      setCert(certificate);
      setTag(certTag);
      const r = await verifyCertificate(certificate, certTag);
      setResult(r.valid ? "✅ VALID — certificate is authentic" : "❌ INVALID");
    } catch (err) {
      setError(err.message);
    }
    setLoading(false);
    e.target.value = "";
  }

  return (
    <div style={{ maxWidth: 700 }}>
      <p style={{ color: "#666" }}>
        Upload a Result ZIP or submit certificate + tag manually.
        The verify endpoint calls AWS KMS VerifyMac (constant-time comparison).
      </p>

      <div style={{ marginBottom: 12 }}>
        <label style={{ cursor: "pointer", color: "#059669" }}>
          Upload Result ZIP
          <input type="file" accept=".zip,application/zip"
            onChange={handleZipUpload} style={{ display: "none" }} />
        </label>
      </div>

      <div>
        <label>Certificate (base64):</label><br />
        <textarea value={cert} onChange={e => setCert(e.target.value)}
          rows={5} style={{ width: "100%", fontFamily: "monospace" }}
          placeholder="eyJjb21wYW55SUQi..." />
      </div>

      <div style={{ marginTop: 8 }}>
        <label>Tag (base64):</label><br />
        <textarea value={tag} onChange={e => setTag(e.target.value)}
          rows={3} style={{ width: "100%", fontFamily: "monospace" }}
          placeholder="a3f8...b2" />
      </div>

      <button onClick={verify} disabled={loading || !cert || !tag}
        style={{ marginTop: 12, background: "#059669", color: "white",
                 padding: "8px 16px" }}>
        Verify Certificate
      </button>

      {result && <p style={{ color: "#10b981", fontSize: 18, marginTop: 12 }}>{result}</p>}
      {error && <p style={{ color: "#ef4444" }}>Error: {error}</p>}
    </div>
  );
}
