
import { useState } from "react";
import { authHeaders } from "../services/api";
import {
    Download,
    FileSpreadsheet,
    FileJson,
    FileCode,
} from "lucide-react";


const API_BASE_URL =
    import.meta.env.VITE_API_BASE_URL ||
    "http://127.0.0.1:8000";


export default function ReportDownload({ scanId }) {
    const [downloading, setDownloading] = useState("");

    async function downloadReport(format) {
        if (!scanId) {
            return;
        }

        setDownloading(format);

        try {
            const response = await fetch(
                `${API_BASE_URL}/api/reports/${encodeURIComponent(scanId)}?format=${format}`,
                {
                    method: "GET",
                    headers: authHeaders(),
                    cache: "no-store",
                }
            );

            if (!response.ok) {
                const errorData = await response.json().catch(() => ({}));

                throw new Error(
                    errorData.detail ||
                    `Report download failed: ${response.status}`
                );
            }

            const blob = await response.blob();
            const objectUrl = window.URL.createObjectURL(blob);

            const link = document.createElement("a");
            link.href = objectUrl;
            link.download = `iam-security-report-${scanId}.${format}`;

            document.body.appendChild(link);
            link.click();
            link.remove();

            window.URL.revokeObjectURL(objectUrl);
        } catch (error) {
            window.alert(error.message);
        } finally {
            setDownloading("");
        }
    }

    if (!scanId) {
        return null;
    }

    return (
        <section className="panel report-download-panel">
            <div className="panel-heading">
                <div>
                    <span className="eyebrow">SCAN EXPORT</span>
                    <h2>Download Security Report</h2>
                    <p>
                        Export the results of your selected scan.
                    </p>
                </div>
                <Download size={22} />
            </div>

            <div className="report-download-actions">
                <button
                    className="secondary-button"
                    onClick={() => downloadReport("csv")}
                    disabled={Boolean(downloading)}
                >
                    <FileSpreadsheet size={17} />
                    {downloading === "csv" ? "Preparing..." : "Download CSV"}
                </button>

                <button
                    className="secondary-button"
                    onClick={() => downloadReport("json")}
                    disabled={Boolean(downloading)}
                >
                    <FileJson size={17} />
                    {downloading === "json" ? "Preparing..." : "Download JSON"}
                </button>

                <button
                    className="secondary-button"
                    onClick={() => downloadReport("html")}
                    disabled={Boolean(downloading)}
                >
                    <FileCode size={17} />
                    {downloading === "html" ? "Preparing..." : "Download HTML"}
                </button>
            </div>
        </section>
    );
}
