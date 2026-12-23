import { useState } from "react";
import { Eye, EyeOff, Lock, ShieldCheck, User } from "lucide-react";
import { useAuth } from "../auth/AuthContext";

export default function LoginPage() {
    const { login, register, sessionExpired } = useAuth();

    const [username, setUsername] = useState("");
    const [password, setPassword] = useState("");
    const [confirm, setConfirm] = useState("");
    const [showPassword, setShowPassword] = useState(false);
    const [error, setError] = useState("");
    const [busy, setBusy] = useState(false);

    const [isSetup, setIsSetup] = useState(false);

    async function handleSubmit(event) {
        event.preventDefault();
        setError("");

        if (isSetup) {
            if (!/^[A-Za-z0-9_.-]{3,50}$/.test(username)) {
                setError("Username must be 3-50 characters: letters, numbers, . _ -");
                return;
            }
            if (password.length < 10) {
                setError("Password must be at least 10 characters.");
                return;
            }
            if (password !== confirm) {
                setError("Passwords do not match.");
                return;
            }
        }

        setBusy(true);
        try {
            if (isSetup) {
                await register(username.trim(), password);
            } else {
                await login(username.trim(), password);
            }
        } catch (err) {
            setError(err.message || "Sign in failed.");
            setPassword("");
            setConfirm("");
        } finally {
            setBusy(false);
        }
    }

    return (
        <div className="login-screen">
            <form className="login-card" onSubmit={handleSubmit} noValidate>
                <div className="login-brand">
                    <div className="brand-icon">
                        <ShieldCheck size={23} />
                    </div>
                    <div>
                        <h2>IAM Sentinel</h2>
                        <span>Security Analyzer</span>
                    </div>
                </div>

                <h1 className="login-title">
                    {isSetup ? "Create your account" : "Sign in"}
                </h1>
                <p className="login-subtitle">
                    {isSetup
                        ? "Choose your own username and password."
                        : "Enter your credentials to access the dashboard."}
                </p>

                {sessionExpired && !error && (
                    <div className="login-notice">
                        Your session has ended. Please sign in again.
                    </div>
                )}
                {error && (
                    <div className="login-error" role="alert">
                        {error}
                    </div>
                )}

                <label className="login-label" htmlFor="login-username">
                    Username
                </label>
                <div className="login-input-wrap">
                    <User size={16} />
                    <input
                        id="login-username"
                        className="text-input"
                        type="text"
                        autoComplete="username"
                        autoFocus
                        value={username}
                        onChange={(e) => setUsername(e.target.value)}
                    />
                </div>

                <label className="login-label" htmlFor="login-password">
                    Password
                </label>
                <div className="login-input-wrap">
                    <Lock size={16} />
                    <input
                        id="login-password"
                        className="text-input"
                        type={showPassword ? "text" : "password"}
                        autoComplete={isSetup ? "new-password" : "current-password"}
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                    />
                    <button
                        type="button"
                        className="login-eye"
                        aria-label={showPassword ? "Hide password" : "Show password"}
                        onClick={() => setShowPassword((v) => !v)}
                    >
                        {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                    </button>
                </div>

                {isSetup && (
                    <>
                        <label className="login-label" htmlFor="login-confirm">
                            Confirm password
                        </label>
                        <div className="login-input-wrap">
                            <Lock size={16} />
                            <input
                                id="login-confirm"
                                className="text-input"
                                type={showPassword ? "text" : "password"}
                                autoComplete="new-password"
                                value={confirm}
                                onChange={(e) => setConfirm(e.target.value)}
                            />
                        </div>
                    </>
                )}

                <button
                    className="primary-button login-submit"
                    type="submit"
                    disabled={busy || !username || !password}
                >
                    {busy
                        ? "Please wait..."
                        : isSetup
                            ? "Create account and sign in"
                            : "Sign in"}
                </button>

                <button
                    type="button"
                    className="login-switch"
                    disabled={busy}
                    onClick={() => {
                        setIsSetup((v) => !v);
                        setError("");
                        setPassword("");
                        setConfirm("");
                    }}
                >
                    {isSetup
                        ? "Already have an account? Sign in"
                        : "New here? Create an account"}
                </button>
            </form>
        </div>
    );
}
