import ReportDownload from "../components/ReportDownload";
import AWSConnectionForm from "../components/AWSConnectionForm";
import { useEffect, useMemo, useState } from "react";
import {
    AlertTriangle,
    CheckCircle2,
    FileWarning,
    RefreshCw,
    Search,
    ShieldCheck,
    Users,
    Play,
} from "lucide-react";

import {
    testAWSConnection,
    startIAMScan,
    getLatestScan,
    updateFindingStatus,
} from "../services/api";

import StatCard from "../components/StatCard";
import RiskCard from "../components/RiskCard";
import FindingsTable from "../components/FindingsTable";
import FindingDetails from "../components/FindingDetails";
import ScanHistory from "../components/ScanHistory";
import AttackPaths from "../components/AttackPaths";

export default function Dashboard({ activePage }) {
    const [statusFilter, setStatusFilter] = useState("all");
    const [resourceFilter, setResourceFilter] = useState("all");
    const [credentials, setCredentials] = useState({
        access_key_id: "",
        secret_access_key: "",
        region: "ap-south-1",
        session_token: "",
    });

    const [connectionDetails, setConnectionDetails] = useState(null);

    const [scan, setScan] = useState(null);
    const [findings, setFindings] = useState([]);

    const [selectedFinding, setSelectedFinding] = useState(null);

    const [severityFilter, setSeverityFilter] = useState("all");
    const [searchTerm, setSearchTerm] = useState("");

    const [connectionStatus, setConnectionStatus] = useState("unknown");
    const [busy, setBusy] = useState(false);
    const [updatingStatus, setUpdatingStatus] = useState(false);

    const [error, setError] = useState("");
    const [message, setMessage] = useState("");

    const result = scan?.result;
    const risk = result?.risk_summary;

    async function loadLatestScan() {
        try {
            const latest = await getLatestScan();

            setScan(latest);
            setFindings(latest.result?.findings || []);
            setError("");
        } catch (err) {
            // A 404 is normal before the first scan.
            setScan(null);
            setFindings([]);
        }
    }

    useEffect(() => {
        loadLatestScan();
    }, []);

    async function handleConnectionTest() {
        setBusy(true);
        setError("");
        setMessage("");
        setConnectionDetails(null);

        try {
            const response = await testAWSConnection({
                ...credentials,
                session_token: credentials.session_token || null,
            });

            setConnectionStatus("connected");
            setConnectionDetails(response.data);
            setMessage("AWS connection verified successfully.");
        } catch (err) {
            setConnectionStatus("failed");
            setError(err.message);
        } finally {
            setBusy(false);
        }
    }

    async function handleStartScan() {
        if (
            !credentials.access_key_id.trim() ||
            !credentials.secret_access_key ||
            !credentials.region
        ) {
            setError("Enter your AWS credentials in the Scan page first.");
            return;
        }

        setBusy(true);
        setError("");
        setMessage("");
        setSelectedFinding(null);

        try {
            const response = await startIAMScan({
                ...credentials,
                session_token: credentials.session_token || null,
            });

            setScan(response);
            setFindings(response.result?.findings || []);
            setConnectionStatus("connected");
            setMessage("IAM security scan completed successfully.");
        } catch (err) {
            setConnectionStatus("failed");
            setError(err.message);
        } finally {
            setBusy(false);
        }
    }

    async function handleFindingStatusChange(finding, newStatus) {
        setUpdatingStatus(true);
        setError("");
        setMessage("");

        try {
            await updateFindingStatus(finding.finding_id, newStatus);

            setFindings((previous) =>
                previous.map((item) =>
                    item.finding_id === finding.finding_id
                        ? { ...item, status: newStatus }
                        : item
                )
            );

            setSelectedFinding((previous) =>
                previous?.finding_id === finding.finding_id
                    ? { ...previous, status: newStatus }
                    : previous
            );

            setMessage("Finding status updated successfully.");
        } catch (err) {
            setError(err.message || "Unable to update finding status.");
        } finally {
            setUpdatingStatus(false);
        }
    }

    const resourceTypes = useMemo(() => {
        return [
            ...new Set(
                findings
                    .map((item) => item.resource_type)
                    .filter(Boolean)
            ),
        ].sort();
    }, [findings]);

    const filteredFindings = useMemo(() => {
        return findings.filter((finding) => {
            const matchesSeverity =
                severityFilter === "all" ||
                finding.severity === severityFilter;

            const matchesStatus =
                statusFilter === "all" ||
                (finding.status || "open") === statusFilter;

            const matchesResource =
                resourceFilter === "all" ||
                finding.resource_type === resourceFilter;

            const search = searchTerm.toLowerCase();

            const matchesSearch =
                !search ||
                finding.title?.toLowerCase().includes(search) ||
                finding.resource_name?.toLowerCase().includes(search) ||
                finding.resource_type?.toLowerCase().includes(search) ||
                finding.check_id?.toLowerCase().includes(search);

            return (
                matchesSeverity &&
                matchesStatus &&
                matchesResource &&
                matchesSearch
            );
        });
    }, [
        findings,
        severityFilter,
        statusFilter,
        resourceFilter,
        searchTerm,
    ]);

    const severityCounts = risk?.severity_counts || {};

    const totalResources =
        Object.values(result?.summary?.resources_analyzed || {})
            .reduce((sum, value) => sum + value, 0);

    const filterProps = {
        searchTerm,
        setSearchTerm,
        severityFilter,
        setSeverityFilter,
        statusFilter,
        setStatusFilter,
        resourceFilter,
        setResourceFilter,
        resourceTypes,
    };

    return (
        <div className="dashboard-content">
            {error && (
                <div className="alert alert-error">
                    <AlertTriangle size={18} />
                    {error}
                </div>
            )}

            {message && (
                <div className="alert alert-success">
                    <CheckCircle2 size={18} />
                    {message}
                </div>
            )}

            {activePage === "dashboard" && (
                <>
                    <section className="welcome-section">
                        <div>
                            <span className="eyebrow">SECURITY OVERVIEW</span>
                            <h2>IAM Security Dashboard</h2>
                            <p>
                                Monitor AWS identity permissions, access risks,
                                and security misconfigurations.
                            </p>
                        </div>

                        <button
                            className="primary-button"
                            onClick={handleStartScan}
                            disabled={busy}
                        >
                            {busy ? (
                                <RefreshCw className="spin" size={17} />
                            ) : (
                                <Play size={17} />
                            )}

                            {busy ? "Scanning AWS..." : "Start New Scan"}
                        </button>
                    </section>

                    <ReportDownload scanId={scan?.scan_id} />

                    <RiskCard risk={risk} />

                    <section className="stats-grid">
                        <StatCard
                            title="Total Findings"
                            value={risk?.total_findings ?? 0}
                            icon={FileWarning}
                            tone="blue"
                            description="Detected security issues"
                        />

                        <StatCard
                            title="Critical Findings"
                            value={severityCounts.critical ?? 0}
                            icon={AlertTriangle}
                            tone="red"
                            description="Require urgent review"
                        />

                        <StatCard
                            title="High Findings"
                            value={severityCounts.high ?? 0}
                            icon={ShieldCheck}
                            tone="orange"
                            description="Require priority review"
                        />

                        <StatCard
                            title="Resources Analyzed"
                            value={totalResources}
                            icon={Users}
                            tone="green"
                            description="Collected IAM resources"
                        />
                    </section>

                    <section className="panel">
                        <div className="panel-heading">
                            <div>
                                <span className="eyebrow">DETECTION RESULTS</span>
                                <h2>Recent Security Findings</h2>
                            </div>

                            <button
                                className="secondary-button"
                                onClick={loadLatestScan}
                            >
                                <RefreshCw size={15} />
                                Refresh
                            </button>
                        </div>

                        <FindingFilters {...filterProps} />

                        <FindingsTable
                            findings={filteredFindings.slice(0, 8)}
                            onSelect={setSelectedFinding}
                        />
                    </section>
                </>
            )}

            {activePage === "findings" && (
                <section className="panel">
                    <div className="panel-heading">
                        <div>
                            <span className="eyebrow">SECURITY ANALYSIS</span>
                            <h2>All Security Findings</h2>
                        </div>
                    </div>

                    <FindingFilters {...filterProps} />

                    <FindingsTable
                        findings={filteredFindings}
                        onSelect={setSelectedFinding}
                    />
                </section>
            )}

            {activePage === "attack-paths" && (
                <AttackPaths attackPaths={result?.attack_paths} />
            )}

            {activePage === "scan" && (
                <AWSConnectionForm
                    credentials={credentials}
                    setCredentials={setCredentials}
                    connectionStatus={connectionStatus}
                    busy={busy}
                    onTestConnection={handleConnectionTest}
                    onStartScan={handleStartScan}
                    connectionDetails={connectionDetails}
                />
            )}

            {activePage === "settings" && (
                <section className="panel">
                    <span className="eyebrow">CONFIGURATION</span>
                    <h2>Application Settings</h2>
                    <p>
                        Enter AWS credentials directly in the Scan page.
                        The application uses them temporarily to connect to AWS.
                    </p>

                    <p>
                        Credentials are not stored in the scan database or browser storage.
                        They are cleared when the Dashboard component is unloaded.
                    </p>
                </section>
            )}

            <FindingDetails
                finding={selectedFinding}
                onClose={() => setSelectedFinding(null)}
                onStatusChange={handleFindingStatusChange}
                updatingStatus={updatingStatus}
            />
        </div>
    );
}

function FindingFilters({
    searchTerm,
    setSearchTerm,
    severityFilter,
    setSeverityFilter,
    statusFilter,
    setStatusFilter,
    resourceFilter,
    setResourceFilter,
    resourceTypes = [],
}) {
    return (
        <div className="finding-filters">
            <div className="search-box">
                <Search size={17} />

                <input
                    value={searchTerm}
                    onChange={(event) => setSearchTerm(event.target.value)}
                    placeholder="Search findings or resources..."
                />
            </div>

            <select
                value={severityFilter}
                onChange={(event) => setSeverityFilter(event.target.value)}
            >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="informational">Informational</option>
            </select>

            <select
                value={statusFilter}
                onChange={(event) => setStatusFilter(event.target.value)}
            >
                <option value="all">All Statuses</option>
                <option value="open">Open</option>
                <option value="acknowledged">Acknowledged</option>
                <option value="resolved">Resolved</option>
                <option value="false_positive">False Positive</option>
            </select>

            <select
                value={resourceFilter}
                onChange={(event) => setResourceFilter(event.target.value)}
            >
                <option value="all">All Resources</option>

                {resourceTypes.map((type) => (
                    <option key={type} value={type}>
                        {type}
                    </option>
                ))}
            </select>
        </div>
    );
}
