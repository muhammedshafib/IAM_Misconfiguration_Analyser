import { Bell, LogOut } from "lucide-react";
import { useAuth } from "../auth/AuthContext";

export default function Topbar({ title, scanStatus }) {
    const { user, logout } = useAuth();

    return (
        <header className="topbar">
            <div>
                <div className="breadcrumb">
                    Security Center / <strong>{title}</strong>
                </div>
                <h1>{title}</h1>
            </div>

            <div className="topbar-actions">
                <div className="system-status">
                    <span className="status-dot" />
                    {scanStatus || "Ready"}
                </div>

                <button className="icon-button" aria-label="Notifications">
                    <Bell size={19} />
                </button>

                {user && (
                    <div className="topbar-user">
                        <div>
                            <strong>{user.username}</strong>
                        </div>
                        <button
                            className="icon-button"
                            aria-label="Sign out"
                            title="Sign out"
                            onClick={logout}
                        >
                            <LogOut size={19} />
                        </button>
                    </div>
                )}
            </div>
        </header>
    );
}
