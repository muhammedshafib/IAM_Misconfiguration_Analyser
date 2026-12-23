export default function RiskCard({ risk }) {
    const score = Math.max(
        0,
        Math.min(100, risk?.risk_score ?? 0)
    );

    const level = risk?.risk_level || "unknown";

    const posture = risk?.security_posture_score ?? 100;

    return (
        <section className="panel risk-panel">
            <div className="panel-heading">
                <div>
                    <span className="eyebrow">SECURITY POSTURE</span>
                    <h2>Account Risk Assessment</h2>
                </div>

                <span className={`risk-badge ${level}`}>
                    {level.toUpperCase()}
                </span>
            </div>

            <div className="risk-main">
                <div
                    className="risk-ring"
                    style={{
                        "--risk-progress": `${score * 3.6}deg`,
                    }}
                >
                    <div className="risk-ring-inner">
                        <strong>{score}</strong>
                        <span>RISK SCORE</span>
                    </div>
                </div>

                <div className="risk-details">
                    <h3>{score}/100</h3>
                    <p>
                        {risk?.total_findings ?? 0} security findings detected
                    </p>

                    <div className="posture-row">
                        <span>Posture score</span>
                        <strong>{posture}/100</strong>
                    </div>

                    <div className="progress-track">
                        <div
                            className="progress-fill posture-fill"
                            style={{ width: `${posture}%` }}
                        />
                    </div>
                </div>
            </div>

            <p className="risk-note">
                Project-defined risk score based on detected findings.
                It is not an official AWS security rating.
            </p>
        </section>
    );
}