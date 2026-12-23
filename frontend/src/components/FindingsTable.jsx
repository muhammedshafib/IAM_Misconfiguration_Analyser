import { ChevronRight, ShieldAlert } from "lucide-react";

export default function FindingsTable({
    findings = [],
    onSelect,
}) {
    if (!findings.length) {
        return (
            <div className="empty-state">
                <ShieldAlert size={34} />
                <h3>No findings available</h3>
                <p>Start an IAM scan to view security findings.</p>
            </div>
        );
    }

    return (
        <div className="table-wrapper">
            <table className="findings-table">
                <thead>
                    <tr>
                        <th>SECURITY ISSUE</th>
                        <th>RESOURCE</th>
                        <th>SEVERITY</th>
                        <th>STATUS</th>
                        <th>RISK</th>
                        <th></th>
                    </tr>
                </thead>

                <tbody>
                    {findings.map((finding) => (
                        <tr
                            key={finding.finding_id}
                            onClick={() => onSelect(finding)}
                            className="finding-row"
                        >
                            <td>
                                <div className="finding-title">
                                    <span className="finding-indicator" />
                                    <div>
                                        <strong>{finding.title}</strong>
                                        <small>{finding.check_id}</small>
                                    </div>
                                </div>
                            </td>

                            <td>
                                <div className="resource-cell">
                                    <strong>{finding.resource_name}</strong>
                                    <small>{finding.resource_type}</small>
                                </div>
                            </td>

                            <td>
                                <span
                                    className={`severity ${finding.severity}`}
                                >
                                    {finding.severity}
                                </span>
                            </td>

                            <td>
                                <span className="status-label">
                                    {(finding.status || "open").replace("_", " ")}
                                </span>
                            </td>

                            <td className="risk-points">
                                {finding.risk_points ?? "-"}
                            </td>

                            <td>
                                <ChevronRight size={17} />
                            </td>
                        </tr>
                    ))}
                </tbody>
            </table>
        </div>
    );
}