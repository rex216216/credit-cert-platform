import React, { useState, useEffect } from "react";
import { Amplify } from "aws-amplify";
import { Authenticator } from "@aws-amplify/ui-react";
import "@aws-amplify/ui-react/styles.css";

import { getSession } from "./apiClient";
import SMEView      from "./components/SMEView";
import EmployeeView from "./components/EmployeeView";
import ReviewerView from "./components/ReviewerView";
import BankView     from "./components/BankView";

const poolId   = import.meta.env.VITE_COGNITO_USER_POOL_ID;
const clientId = import.meta.env.VITE_COGNITO_CLIENT_ID;
const apiUrl   = import.meta.env.VITE_API_URL;
const apiKey   = import.meta.env.VITE_API_KEY;
const envOk    = poolId && clientId && apiUrl;

if (envOk) {
  Amplify.configure({
    Auth: {
      Cognito: {
        userPoolId:       poolId,
        userPoolClientId: clientId,
        loginWith: { email: true },
        signUpVerificationMethod: "code",
      },
    },
  });
}

const GROUP_VIEW = {
  SME:      SMEView,
  User:     SMEView,
  Employee: EmployeeView,
  Reviewer: ReviewerView,
  Bank:     BankView,
};

const GROUP_LABEL = {
  SME: "SME Applicant", User: "SME Applicant",
  Employee: "Employee",
  Reviewer: "Reviewer",
  Bank: "Bank",
};

function LoginDebugFooter() {
  const suffix = poolId ? poolId.slice(-8) : "?";
  const port = typeof window !== "undefined" ? (window.location.port || "80") : "?";
  return (
    <p style={{
      marginTop: 16, fontSize: 12, color: "#6b7280", textAlign: "center",
    }}>
      Dev: pool …{suffix} · port {port}
      {port === "5174" && (
        <span style={{ color: "#b45309" }}>
          {" "}— port 5173 may be a stale tab; use this URL only
        </span>
      )}
    </p>
  );
}

function EnvSetupError() {
  const missing = [];
  if (!poolId) missing.push("VITE_COGNITO_USER_POOL_ID");
  if (!clientId) missing.push("VITE_COGNITO_CLIENT_ID");
  if (!apiUrl) missing.push("VITE_API_URL");
  return (
    <div style={{ padding: 24, fontFamily: "sans-serif", maxWidth: 640 }}>
      <h1>Setup required</h1>
      <p>Missing in root <code>.env</code>: {missing.join(", ")}</p>
      <p>From the project root run:</p>
      <pre style={{ background: "#f3f4f6", padding: 12 }}>
{`python scripts/fetch_api_key.py
powershell -File scripts/fill_env_from_state.ps1
cd files_implemented/frontend
npm run dev`}
      </pre>
      <p>Then restart Vite (env is read at startup).</p>
      {!apiKey && apiUrl && (
        <p style={{ color: "#b45309" }}>
          VITE_API_KEY is empty — Bank verify will fail until you run fetch_api_key.py.
        </p>
      )}
    </div>
  );
}

function AuthenticatedApp({ signOut }) {
  const [session, setSession] = useState(null);
  const [active, setActive] = useState(null);

  useEffect(() => {
    getSession().then(setSession).catch(console.error);
  }, []);

  useEffect(() => {
    if (!session || active) return;
    const first = session.groups.find(g => GROUP_VIEW[g]);
    if (first) setActive(first);
  }, [session, active]);

  if (!session) return <p style={{ padding: 24 }}>Loading…</p>;

  const roles = session.groups.filter(g => GROUP_VIEW[g]);
  const ActiveView = GROUP_VIEW[active] || SMEView;

  return (
    <div style={{ padding: 24, fontFamily: "sans-serif", maxWidth: 900 }}>
      <h1>Credit Rating Certificate System</h1>
      <p style={{ color: "#666" }}>
        Signed in as <b>{session.email}</b>
      </p>

      {roles.length > 1 && (
        <div style={{ marginBottom: 12 }}>
          <span style={{ marginRight: 8 }}>Switch role:</span>
          {roles.map(r => (
            <button key={r} onClick={() => setActive(r)}
              style={{
                marginRight: 8, fontWeight: active === r ? "bold" : "normal",
                border: active === r ? "2px solid #3b82f6" : "1px solid #ccc",
                padding: "4px 12px",
              }}>
              {GROUP_LABEL[r]}
            </button>
          ))}
        </div>
      )}

      {roles.length === 0 && (
        <div style={{ padding: 16, border: "1px solid #ef4444", color: "#ef4444" }}>
          Your account is not in any Cognito group (SME/Employee/Reviewer/Bank).
          Ask an admin to add you to a group.
        </div>
      )}

      <hr style={{ margin: "12px 0" }} />

      {roles.length > 0 && (
        <>
          <h2>{GROUP_LABEL[active]}</h2>
          <ActiveView />
        </>
      )}

      <hr style={{ margin: "24px 0" }} />
      <button onClick={signOut}>Sign out</button>
    </div>
  );
}

export default function App() {
  if (!envOk) return <EnvSetupError />;

  return (
    <div>
      <Authenticator loginMechanisms={["email"]}>
        {({ signOut }) => <AuthenticatedApp signOut={signOut} />}
      </Authenticator>
      {import.meta.env.DEV && <LoginDebugFooter />}
    </div>
  );
}
