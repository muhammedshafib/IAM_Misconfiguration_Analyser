
const API_BASE_URL =
    import.meta.env.VITE_API_BASE_URL ||
    "http://127.0.0.1:8000";


// ---------- Session token (kept in sessionStorage: cleared when the tab closes) ----------

const TOKEN_KEY = "iam_sentinel_token";

export function getToken() {
    try {
        return sessionStorage.getItem(TOKEN_KEY);
    } catch {
        return null;
    }
}

export function setToken(token) {
    try {
        if (token) {
            sessionStorage.setItem(TOKEN_KEY, token);
        } else {
            sessionStorage.removeItem(TOKEN_KEY);
        }
    } catch {
        // storage unavailable; user will simply need to sign in again
    }
}

export function authHeaders() {
    const token = getToken();
    return token ? { Authorization: `Bearer ${token}` } : {};
}

// App registers a callback so an expired/revoked session returns to the login page.
let unauthorizedHandler = null;

export function onUnauthorized(handler) {
    unauthorizedHandler = handler;
}


async function apiRequest(path, options = {}) {
    const response = await fetch(
        `${API_BASE_URL}${path}`,
        {
            ...options,
            headers: {
                "Content-Type": "application/json",
                ...authHeaders(),
                ...(options.headers || {}),
            },
            cache: "no-store",
        }
    );

    const data = await response.json().catch(() => ({}));

    // A 401 on a normal request means the session expired or was revoked.
    // (Login attempts pass skipAuthRedirect so a wrong password isn't treated as expiry.)
    if (response.status === 401 && !options.skipAuthRedirect && unauthorizedHandler) {
        unauthorizedHandler();
    }

    if (!response.ok) {
        throw new Error(
            data.detail || `API request failed: ${response.status}`
        );
    }

    return data;
}


// Test AWS credentials entered in the frontend.
export function testAWSConnection(credentials) {
    return apiRequest("/api/connection/test", {
        method: "POST",
        body: JSON.stringify(credentials),
    });
}


// Start an IAM scan using the entered AWS credentials.
export function startIAMScan(credentials) {
    return apiRequest("/api/scan/start", {
        method: "POST",
        body: JSON.stringify(credentials),
    });
}


// Get latest scan.
export function getLatestScan() {
    return apiRequest("/api/scan/latest");
}


// Get scan history.
export function getScanHistory(limit = 50) {
    return apiRequest(
        `/api/scan/history?limit=${encodeURIComponent(limit)}`
    );
}


// Get findings.
export function getFindings(filters = {}) {
    const params = new URLSearchParams();

    Object.entries(filters).forEach(([key, value]) => {
        if (value !== undefined && value !== null && value !== "") {
            params.append(key, value);
        }
    });

    const query = params.toString();

    return apiRequest(
        `/api/findings${query ? `?${query}` : ""}`
    );
}


// Update finding status.
export function updateFindingStatus(findingId, status) {
    return apiRequest(
        `/api/findings/${encodeURIComponent(findingId)}/status`,
        {
            method: "PATCH",
            body: JSON.stringify({ status }),
        }
    );
}



// ---------- Authentication ----------

export function loginUser(username, password) {
    return apiRequest("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ username, password }),
        skipAuthRedirect: true,
    });
}

export function registerUser(username, password) {
    return apiRequest("/api/auth/register", {
        method: "POST",
        body: JSON.stringify({ username, password }),
        skipAuthRedirect: true,
    });
}

export function logoutUser() {
    return apiRequest("/api/auth/logout", {
        method: "POST",
        skipAuthRedirect: true,
    });
}

export function getCurrentUser() {
    return apiRequest("/api/auth/me");
}
