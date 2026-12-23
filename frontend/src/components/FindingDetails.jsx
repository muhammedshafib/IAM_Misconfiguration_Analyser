
import { useState } from "react";
import {
    X,
    ShieldAlert,
    Lightbulb,
    FileSearch,
} from "lucide-react";

export default function FindingDetails({
    finding,
    onClose,
    onStatusChange,
    updatingStatus = false,
}) {
    const [newStatus, setNewStatus] = useState("");

    if (!finding) return null;

    const currentStatus = finding.status || "open";

    async function handleStatusUpdate() {
        if (!newStatus || newStatus === currentStatus) return;

        await onStatusChange(finding, newStatus);
        setNewStatus("");
    }

    return (
        <div className="drawer-backdrop" onClick={onClose}>
            <aside
                className="details-drawer"
                onClick={(event) => event.stopPropagation()}
            >
                <div className="drawer-header">
                    <div>
                        <span className="eyebrow">FINDING DETAILS</span>
                        <h2>Security Finding</h2>
                    </div>

                    <button
                        className="icon-button"
                        onClick={onClose}
                        aria-label="Close finding details"
                    >
                        <X size={19} />
                    </button>
                </div>

                <div className="drawer-content">
                    <span className={`severity ${finding.severity}`}>
                        {finding.severity}
                    </span>

                    <h2 className="drawer-title">{finding.title}</h2>

                    <p className="drawer-description">
                        {finding.description || "No description available."}
                    </p>

                    <div className="detail-block">
                        <h3>
                            <ShieldAlert size={17} />
                            Resource information
                        </h3>

                        <div className="detail-line">
                            <span>Resource</span>
                            <strong>{finding.resource_name || "Unknown"}</strong>
                        </div>

                        <div className="detail-line">
                            <span>Resource type</span>
                            <strong>{finding.resource_type || "Unknown"}</strong>
                        </div>

                        <div className="detail-line">
                            <span>Resource ARN</span>
                            <strong className="break-text">
                                {finding.resource_arn || "Not available"}
                            </strong>
                        </div>

                        <div className="detail-line">
                            <span>Check ID</span>
                            <strong>{finding.check_id || "Not available"}</strong>
                        </div>

                        <div className="detail-line">
                            <span>Finding ID</span>
                            <strong>{finding.finding_id}</strong>
                        </div>

                        <div className="detail-line">
                            <span>Risk points</span>
                            <strong>{finding.risk_points ?? 0}</strong>
                        </div>
                    </div>

                    <div className="detail-block">
                        <h3>
                            <FileSearch size={17} />
                            Evidence
                        </h3>

                        <pre className="evidence-code">
                            {JSON.stringify(finding.evidence || {}, null, 2)}
                        </pre>
                    </div>

                    <div className="recommendation-block">
                        <h3>
                            <Lightbulb size={17} />
                            Recommended remediation
                        </h3>

                        <p>
                            {finding.recommendation ||
                                "Review this resource and apply the appropriate security controls."}
                        </p>
                    </div>

                    <div className="detail-block">
                        <h3>Finding status</h3>

                        <div className="detail-line">
                            <span>Current status</span>
                            <strong className="status-label">
                                {currentStatus.replaceAll("_", " ")}
                            </strong>
                        </div>

                        <label className="field-label" htmlFor="finding-status">
                            Update status
                        </label>

                        <select
                            id="finding-status"
                            className="text-input"
                            value={newStatus}
                            onChange={(event) => setNewStatus(event.target.value)}
                        >
                            <option value="">Choose status</option>
                            <option value="open">Open</option>
                            <option value="acknowledged">Acknowledged</option>
                            <option value="resolved">Resolved</option>
                            <option value="false_positive">False positive</option>
                        </select>

                        <button
                            className="primary-button status-update-button"
                            onClick={handleStatusUpdate}
                            disabled={
                                updatingStatus ||
                                !newStatus ||
                                newStatus === currentStatus
                            }
                        >
                            {updatingStatus ? "Updating..." : "Save status"}
                        </button>
                    </div>
                </div>
            </aside>
        </div>
    );
}
