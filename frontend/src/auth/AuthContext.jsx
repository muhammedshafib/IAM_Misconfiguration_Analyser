import {
    createContext,
    useCallback,
    useContext,
    useEffect,
    useMemo,
    useState,
} from "react";
import {
    getCurrentUser,
    getToken,
    loginUser,
    logoutUser,
    onUnauthorized,
    setToken,
    registerUser,
} from "../services/api";

const AuthContext = createContext(null);

export function useAuth() {
    return useContext(AuthContext);
}

export function AuthProvider({ children }) {
    const [user, setUser] = useState(null);
    const [loading, setLoading] = useState(true);
    const [sessionExpired, setSessionExpired] = useState(false);

    // Restore the session on page load.
    useEffect(() => {
        let cancelled = false;

        async function init() {
            try {
                if (getToken()) {
                    const me = await getCurrentUser();
                    if (!cancelled) setUser(me);
                }
            } catch {
                setToken(null);
            } finally {
                if (!cancelled) setLoading(false);
            }
        }

        init();
        return () => {
            cancelled = true;
        };
    }, []);

    // Any 401 from the API drops back to the login page.
    useEffect(() => {
        onUnauthorized(() => {
            setToken(null);
            setUser(null);
            setSessionExpired(true);
        });
        return () => onUnauthorized(null);
    }, []);

    const login = useCallback(async (username, password) => {
        const data = await loginUser(username, password);
        setToken(data.access_token);
        setSessionExpired(false);
        setUser(data.user);
    }, []);

    const register = useCallback(async (username, password) => {
        const data = await registerUser(username, password);
        setToken(data.access_token);
        setSessionExpired(false);
        setUser(data.user);
    }, []);

    const logout = useCallback(async () => {
        try {
            await logoutUser();
        } catch {
            // even if the server call fails, clear the local session
        }
        setToken(null);
        setUser(null);
        setSessionExpired(false);
    }, []);

    const value = useMemo(
        () => ({ user, loading, sessionExpired, login, register, logout }),
        [user, loading, sessionExpired, login, register, logout]
    );

    return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
