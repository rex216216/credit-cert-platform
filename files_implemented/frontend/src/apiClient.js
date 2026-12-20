import { fetchAuthSession } from "aws-amplify/auth";

const API = import.meta.env.VITE_API_URL;

function _parseGroups(payload) {
  const raw = payload?.["cognito:groups"] ?? [];
  if (Array.isArray(raw)) return raw.filter(Boolean);
  if (typeof raw === "string" && raw.trim()) {
    return raw.split(",").map(g => g.trim()).filter(Boolean);
  }
  return [];
}

/** Get the current user's ID token and Cognito groups. */
export async function getSession() {
  const session = await fetchAuthSession();
  const idToken = session.tokens?.idToken;
  const accessToken = session.tokens?.accessToken;
  const idPayload = idToken?.payload ?? {};
  const accessPayload = accessToken?.payload ?? {};
  const groups = _parseGroups(idPayload).length
    ? _parseGroups(idPayload)
    : _parseGroups(accessPayload);
  return {
    token:  idToken?.toString(),
    email:  idPayload.email ?? accessPayload.email,
    groups,
  };
}

/** Authenticated fetch against the workflow API. */
export async function api(path, { method = "GET", body } = {}) {
  const { token } = await getSession();
  const res = await fetch(`${API}${path}`, {
    method,
    headers: {
      "Content-Type": "application/json",
      Authorization: token,
    },
    body: body ? JSON.stringify(body) : undefined,
  });

  const text = await res.text();
  let data;
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { raw: text };
  }

  if (!res.ok) {
    throw new Error(data.error || data.message || `HTTP ${res.status}`);
  }
  return data;
}

/** Verify endpoint uses an API key, not a Cognito token. */
export async function verifyCertificate(certificate, tag) {
  const res = await fetch(`${API}/v1/verify`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-api-key": import.meta.env.VITE_API_KEY,
    },
    body: JSON.stringify({ certificate, tag }),
  });
  const text = await res.text();
  let data;
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { raw: text };
  }
  if (!res.ok) {
    throw new Error(data.message || data.error || `HTTP ${res.status}`);
  }
  return data;
}

export const STATUS_COLORS = {
  DRAFT:           "#6b7280",
  LOCKED:          "#f59e0b",
  EMPLOYEE_REVIEW: "#3b82f6",
  REVIEWER_REVIEW: "#8b5cf6",
  APPROVED:        "#10b981",
  REJECTED:        "#ef4444",
  NEEDS_REVISION:  "#f97316",
  ISSUANCE_FAILED: "#ef4444",
};
