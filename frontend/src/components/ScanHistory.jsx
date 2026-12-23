import { useEffect, useState } from "react";

import { getScanHistory } from "../services/api";


export default function ScanHistory() {

    const [scans, setScans] = useState([]);

    const [loading, setLoading] = useState(true);

    const [error, setError] = useState("");


    useEffect(() => {

        async function loadHistory() {

            try {

                const data = await getScanHistory();

                setScans(data);

            } catch (err) {

                setError(
                    err.message || "Unable to load scan history."
                );

            } finally {

                setLoading(false);

            }

        }

        loadHistory();

    }, []);


    if (loading) {

        return <p>Loading scan history...</p>;

    }


    if (error) {

        return <p role="alert">{error}</p>;

    }


    return (

        <section className="scan-history">

            <div className="section-heading">

                <div>

                    <h2>Scan History</h2>

                    <p>
                        Previous AWS IAM security assessments
                    </p>

                </div>

            </div>


            {scans.length === 0 ? (

                <p>
                    No previous scans found. Start a new scan.
                </p>

            ) : (

                <div className="table-container">

                    <table>

                        <thead>

                            <tr>

                                <th>Scan ID</th>

                                <th>Profile</th>

                                <th>Date</th>

                                <th>Risk Level</th>

                                <th>Findings</th>

                                <th>Status</th>

                            </tr>

                        </thead>


                        <tbody>

                            {scans.map((scan) => (

                                <tr key={scan.scan_id}>

                                    <td>
                                        {scan.scan_id.slice(0, 8)}...
                                    </td>

                                    <td>
                                        {scan.profile_name}
                                    </td>

                                    <td>
                                        {scan.started_at
                                            ? new Date(
                                                scan.started_at
                                            ).toLocaleString()
                                            : "—"}
                                    </td>

                                    <td>
                                        {scan.risk_level || "Unknown"}
                                    </td>

                                    <td>
                                        {scan.total_findings}
                                    </td>

                                    <td>
                                        {scan.status}
                                    </td>

                                </tr>

                            ))}

                        </tbody>

                    </table>

                </div>

            )}

        </section>

    );

}