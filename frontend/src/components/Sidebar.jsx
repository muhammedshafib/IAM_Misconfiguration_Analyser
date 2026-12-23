import {
    ShieldCheck,
    LayoutDashboard,
    ScanSearch,
    FileWarning,
    Settings,
    Cloud,
    Crosshair,
} from "lucide-react";

export default function Sidebar({ activePage, setActivePage }) {
    const menuItems = [
        {
            id: "dashboard",
            label: "Overview",
            icon: LayoutDashboard,
        },
        {
            id: "findings",
            label: "Security Findings",
            icon: FileWarning,
        },
        {
            id: "attack-paths",
            label: "Attack Paths",
            icon: Crosshair,
        },
        {
            id: "scan",
            label: "IAM Scanner",
            icon: ScanSearch,
        },
    ];

    return (
        <aside className="sidebar">
            <div className="brand">
                <div className="brand-icon">
                    <ShieldCheck size={23} />
                </div>

                <div>
                    <h2>IAM Sentinel</h2>
                    <span>Security Analyzer</span>
                </div>
            </div>

            <div className="sidebar-label">WORKSPACE</div>

            <nav className="sidebar-nav">
                {menuItems.map((item) => {
                    const Icon = item.icon;

                    return (
                        <button
                            key={item.id}
                            className={`nav-item ${activePage === item.id ? "active" : ""
                                }`}
                            onClick={() => setActivePage(item.id)}
                        >
                            <Icon size={18} />
                            <span>{item.label}</span>
                        </button>
                    );
                })}
            </nav>

            <div className="sidebar-bottom">
                <div className="cloud-status">
                    <Cloud size={18} />
                    <div>
                        <strong>AWS Assessment</strong>
                        <span>Read-only scan mode</span>
                    </div>
                </div>

                <button
                    className="nav-item"
                    onClick={() => setActivePage("settings")}
                >
                    <Settings size={18} />
                    <span>Settings</span>
                </button>
            </div>
        </aside>
    );
}