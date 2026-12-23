import { ShieldAlert, ArrowRight, Crosshair, Info } from "lucide-react";

function ShortArn({ arn }) {
    if (!arn || arn === "ADMIN") {
        return <code className="arn-pill admin-pill">ADMIN</code>;
    }

    const parts = arn.split(":");
    const tail = parts[parts.length - 1] || arn;

    return <code className="arn-pill" title={arn}>{tail}</code>;
}

function AttackPathCard({ path, index }) {
    const steps = path.steps || [];

    return (
        <div className="attack-path-card">
            <div className="attack-path-head">
                <Crosshair size={16} />
                <span>Path {index + 1}</span>
                <span className="path-length">{steps.length} step(s) to ADMIN</span>
            </div>

            <div className="attack-path-chain">
                {steps.map((step, i) => (
                    <div className="attack-step" key={i}>
                        <div className="attack-step-nodes">
                            <ShortArn arn={step.from} />
                            <div className="attack-step-via">
                                <ArrowRight size={14} />
                                <span>{step.technique}</span>
                            </div>
                            <ShortArn arn={step.to} />
                        </div>
                        <span className="mitre-tag">MITRE {step.mitre_id}</span>
                    </div>
                ))}
            </div>
        </div>
    );
}

export default function AttackPaths({ attackPaths }) {
    const paths = attackPaths || [];

    return (
        <section className="panel attack-paths-panel">
            <div className="panel-heading">
                <div>
                    <span className="eyebrow">RED-TEAM VIEW</span>
                    <h2>
                        <ShieldAlert size={18} style={{ verticalAlign: "-3px", marginRight: 6 }} />
                        Attack Path Analysis
                    </h2>
                    <p>
                        Chains of existing IAM findings showing how a low-privilege
                        identity could reach Administrator-equivalent access.
                        Computed by static graph analysis over the already-collected
                        scan data &mdash; no AWS action is ever performed.
                    </p>
                </div>
            </div>

            <div className="callout-notice">
                <Info size={16} />
                <span>
                    Read-only. These paths are derived from permissions already
                    found in the account; nothing here assumes a role, creates a
                    key, or changes a policy. Use the backend endpoint
                    <code> POST /api/scan/&#123;scan_id&#125;/attack-paths/validate</code>{" "}
                    to confirm a path with AWS's own non-destructive policy
                    simulator (<code>iam:SimulatePrincipalPolicy</code>) before
                    treating it as confirmed-exploitable.
                </span>
            </div>

            {paths.length === 0 ? (
                <div className="empty-state">
                    <ShieldAlert size={28} />
                    <p>
                        No privilege-escalation chain to Administrator-equivalent
                        access was found in the current scan. Run a scan first if
                        you have not already.
                    </p>
                </div>
            ) : (
                <div className="attack-path-list">
                    {paths.map((path, i) => (
                        <AttackPathCard key={i} path={path} index={i} />
                    ))}
                </div>
            )}
        </section>
    );
}
