
import { useState } from "react";
import {
    Eye,
    EyeOff,
    Cloud,
    Play,
    RefreshCw,
    ShieldCheck,
} from "lucide-react";


export default function AWSConnectionForm({
    credentials,
    setCredentials,
    connectionStatus,
    busy,
    onTestConnection,
    onStartScan,
    connectionDetails,
}) {
    const [showSecret, setShowSecret] = useState(false);
    const [showToken, setShowToken] = useState(false);

    function updateField(field, value) {
        setCredentials((previous) => ({
            ...previous,
            [field]: value,
        }));
    }

    const canSubmit =
        credentials.access_key_id.trim().length >= 16 &&
        credentials.secret_access_key.length > 0 &&
        credentials.region.length > 0;

    return (
        <section className="panel aws-connection-panel">
            <div className="aws-form-heading">
                <div>
                    <span className="eyebrow">AWS ACCOUNT CONNECTION</span>
                    <h2>Connect Your AWS Account</h2>
                    <p>
                        Enter your AWS credentials to test the connection
                        and scan IAM resources.
                    </p>
                </div>

                <div className="aws-form-icon">
                    <Cloud size={25} />
                </div>
            </div>

            <div className="credential-notice">
                <ShieldCheck size={18} />
                <span>
                    Credentials are held temporarily in this browser
                    session and are not saved in the scan database.
                </span>
            </div>

            <div className="aws-form-grid">
                <div className="aws-field full-width">
                    <label htmlFor="aws-access-key">
                        AWS Access Key ID
                    </label>

                    <input
                        id="aws-access-key"
                        className="text-input"
                        type="text"
                        autoComplete="off"
                        spellCheck="false"
                        value={credentials.access_key_id}
                        onChange={(event) =>
                            updateField("access_key_id", event.target.value)
                        }
                        placeholder="Enter AWS Access Key ID"
                    />
                </div>

                <div className="aws-field full-width">
                    <label htmlFor="aws-secret-key">
                        AWS Secret Access Key
                    </label>

                    <div className="secret-input-wrapper">
                        <input
                            id="aws-secret-key"
                            className="text-input"
                            type={showSecret ? "text" : "password"}
                            autoComplete="new-password"
                            value={credentials.secret_access_key}
                            onChange={(event) =>
                                updateField(
                                    "secret_access_key",
                                    event.target.value
                                )
                            }
                            placeholder="Enter AWS Secret Access Key"
                        />

                        <button
                            type="button"
                            className="secret-toggle"
                            onClick={() => setShowSecret((value) => !value)}
                            aria-label={
                                showSecret
                                    ? "Hide secret key"
                                    : "Show secret key"
                            }
                        >
                            {showSecret ? (
                                <EyeOff size={17} />
                            ) : (
                                <Eye size={17} />
                            )}
                        </button>
                    </div>
                </div>

                <div className="aws-field">
                    <label htmlFor="aws-region">AWS Region</label>

                    <select
                        id="aws-region"
                        className="text-input"
                        value={credentials.region}
                        onChange={(event) =>
                            updateField("region", event.target.value)
                        }
                    >
                        <option value="ap-south-1">
                            Asia Pacific (Mumbai) - ap-south-1
                        </option>
                        <option value="ap-south-2">
                            Asia Pacific (Hyderabad) - ap-south-2
                        </option>
                        <option value="us-east-1">
                            US East (N. Virginia) - us-east-1
                        </option>
                        <option value="us-east-2">
                            US East (Ohio) - us-east-2
                        </option>
                        <option value="us-west-1">
                            US West (N. California) - us-west-1
                        </option>
                        <option value="us-west-2">
                            US West (Oregon) - us-west-2
                        </option>
                        <option value="eu-west-1">
                            Europe (Ireland) - eu-west-1
                        </option>
                        <option value="eu-central-1">
                            Europe (Frankfurt) - eu-central-1
                        </option>
                        <option value="ap-southeast-1">
                            Asia Pacific (Singapore) - ap-southeast-1
                        </option>
                        <option value="ap-southeast-2">
                            Asia Pacific (Sydney) - ap-southeast-2
                        </option>
                    </select>
                </div>

                <div className="aws-field">
                    <label htmlFor="aws-session-token">
                        AWS Session Token
                        <span className="optional-label">Optional</span>
                    </label>

                    <div className="secret-input-wrapper">
                        <input
                            id="aws-session-token"
                            className="text-input"
                            type={showToken ? "text" : "password"}
                            autoComplete="off"
                            value={credentials.session_token}
                            onChange={(event) =>
                                updateField(
                                    "session_token",
                                    event.target.value
                                )
                            }
                            placeholder="Only for temporary credentials"
                        />

                        <button
                            type="button"
                            className="secret-toggle"
                            onClick={() => setShowToken((value) => !value)}
                            aria-label={
                                showToken
                                    ? "Hide session token"
                                    : "Show session token"
                            }
                        >
                            {showToken ? (
                                <EyeOff size={17} />
                            ) : (
                                <Eye size={17} />
                            )}
                        </button>
                    </div>
                </div>
            </div>

            <div className="aws-form-actions">
                <button
                    type="button"
                    className="secondary-button"
                    onClick={onTestConnection}
                    disabled={busy || !canSubmit}
                >
                    {busy ? (
                        <RefreshCw className="spin" size={16} />
                    ) : (
                        <Cloud size={16} />
                    )}
                    Test AWS Connection
                </button>

                <button
                    type="button"
                    className="primary-button"
                    onClick={onStartScan}
                    disabled={busy || !canSubmit}
                >
                    {busy ? (
                        <RefreshCw className="spin" size={16} />
                    ) : (
                        <Play size={16} />
                    )}
                    {busy ? "Please wait..." : "Start IAM Scan"}
                </button>
            </div>

            <div className="connection-status">
                <span
                    className={`status-dot ${connectionStatus === "connected"
                            ? "connected"
                            : connectionStatus === "failed"
                                ? "failed"
                                : ""
                        }`}
                />

                AWS connection: {connectionStatus}
            </div>

            {connectionDetails && (
                <div className="aws-identity-result">
                    <h3>Connected AWS Identity</h3>

                    <p>
                        <span>Account ID</span>
                        <strong>{connectionDetails.account_id}</strong>
                    </p>

                    <p>
                        <span>Identity Type</span>
                        <strong>{connectionDetails.identity_type}</strong>
                    </p>

                    <p>
                        <span>Region</span>
                        <strong>{connectionDetails.region}</strong>
                    </p>

                    <p>
                        <span>ARN</span>
                        <strong className="break-text">
                            {connectionDetails.arn}
                        </strong>
                    </p>
                </div>
            )}
        </section>
    );
}
