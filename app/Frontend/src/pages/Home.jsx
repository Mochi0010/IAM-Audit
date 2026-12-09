import React, { useState } from 'react';
import Container from 'react-bootstrap/Container';
import Row from 'react-bootstrap/Row';
import Col from 'react-bootstrap/Col';
import Button from 'react-bootstrap/Button';
import Spinner from 'react-bootstrap/Spinner';
import Nav from 'react-bootstrap/Nav';
import '../index.css';

function Sparkline({ trajectory }) {
    if (!trajectory || trajectory.length < 2) return null;
    const values = trajectory.map(t => t.value);
    const min = Math.min(...values);
    const max = Math.max(...values);
    const range = max - min || 1;

    return (
        <div className="sparkline">
            {values.map((v, i) => {
                const height = Math.max(4, ((v - min) / range) * 28);
                const isLast = i === values.length - 1;
                return (
                    <div
                        key={i}
                        className={`sparkline-bar ${isLast ? 'last' : ''}`}
                        style={{ height: `${height}px` }}
                        title={`T${i + 1}: ${v.toFixed(4)}`}
                    />
                );
            })}
        </div>
    );
}

function Home() {
    const [mode, setMode] = useState('static');
    const [file, setFile] = useState(null);
    const [files, setFiles] = useState([]);
    const [results, setResults] = useState(null);
    const [loading, setLoading] = useState(false);

    const handleFileChange = (e) => setFile(e.target.files[0]);
    const handleFilesChange = (e) => setFiles(Array.from(e.target.files));

    const runStaticAudit = async () => {
        if (!file) { alert("Please upload a file first!"); return; }
        setLoading(true);
        setResults(null);
        const formData = new FormData();
        formData.append('file', file);

        try {
            const response = await fetch('http://127.0.0.1:5000/audit', {
                method: 'POST', body: formData,
            });
            const data = await response.json();
            if (data.results) {
                setResults({ type: 'static', data: data.results });
            } else {
                alert("Error: " + (data.error || "Unknown error"));
            }
        } catch (error) {
            console.error("Connection failed:", error);
            alert("Could not connect to the Flask backend.");
        } finally {
            setLoading(false);
        }
    };

    const runTemporalAudit = async () => {
        if (files.length < 2) { alert("Upload at least 2 snapshot CSVs!"); return; }
        setLoading(true);
        setResults(null);
        const formData = new FormData();
        files.forEach(f => formData.append('snapshots', f));

        try {
            const response = await fetch('http://127.0.0.1:5000/temporal-audit', {
                method: 'POST', body: formData,
            });
            const data = await response.json();
            if (data.results) {
                setResults({ type: 'temporal', data: data.results });
            } else {
                alert("Error: " + (data.error || "Unknown error"));
            }
        } catch (error) {
            console.error("Connection failed:", error);
            alert("Could not connect to the Flask backend.");
        } finally {
            setLoading(false);
        }
    };

    const runAudit = mode === 'static' ? runStaticAudit : runTemporalAudit;

    const staticUsers = results?.type === 'static' ? (results.data?.users || []) : [];
    const temporalUsers = results?.type === 'temporal' ? (results.data?.users || []) : [];
    const temporalStats = results?.type === 'temporal' ? (results.data?.stats || {}) : {};
    const snapshotInfo = results?.type === 'temporal' ? (results.data?.snapshots || []) : [];

    const highCount = results?.type === 'static'
        ? staticUsers.filter(u => u.level === 'HIGH').length
        : temporalUsers.filter(u => u.drift_level === 'HIGH').length;
    const medCount = results?.type === 'static'
        ? staticUsers.filter(u => u.level === 'MEDIUM').length
        : temporalUsers.filter(u => u.drift_level === 'MEDIUM').length;

    return (
        <Container fluid className="p-0">
            <Row className="g-0">
                <Col xs="auto" className="sidebar d-none d-md-block" style={{ width: '240px' }}>
                    <div className="brand">
                    </div>
                    <Nav className="flex-column gap-1">
                        <Nav.Link
                            className={mode === 'static' ? 'active' : ''}
                            onClick={() => { setMode('static'); setResults(null); }}
                        >
                            <span className="nav-icon">📊</span> Static Audit
                        </Nav.Link>
                        <Nav.Link
                            className={mode === 'temporal' ? 'active' : ''}
                            onClick={() => { setMode('temporal'); setResults(null); }}
                        >
                            <span className="nav-icon">📈</span> Temporal Audit
                        </Nav.Link>
                    </Nav>
                </Col>

                <Col className="main-content">
                    <div className="page-header">
                        <h1>{mode === 'static' ? 'IAM Security Audit' : 'Temporal Drift Analysis'}</h1>
                        <p>{mode === 'static'
                            ? 'Upload an IAM dataset to detect anomalous users and misconfigurations'
                            : 'Upload multiple snapshots to detect privilege escalation over time'
                        }</p>
                    </div>

                    <div className="mode-toggle d-md-none mb-3">
                        <button
                            className={`mode-btn ${mode === 'static' ? 'active' : ''}`}
                            onClick={() => { setMode('static'); setResults(null); }}
                        >📊 Static</button>
                        <button
                            className={`mode-btn ${mode === 'temporal' ? 'active' : ''}`}
                            onClick={() => { setMode('temporal'); setResults(null); }}
                        >📈 Temporal</button>
                    </div>

                    <div className="upload-card">
                        <Row className="align-items-end g-3">
                            <Col md={7}>
                                {mode === 'static' ? (
                                    <>
                                        <label className="form-label">Dataset File</label>
                                        <input
                                            id="file-upload"
                                            type="file"
                                            className="form-control"
                                            onChange={handleFileChange}
                                            accept=".csv,.graphml"
                                        />
                                    </>
                                ) : (
                                    <>
                                        <label className="form-label">
                                            Snapshot Files
                                            <span className="snapshot-hint"> — select 2+ CSVs in chronological order</span>
                                        </label>
                                        <input
                                            id="files-upload"
                                            type="file"
                                            className="form-control"
                                            onChange={handleFilesChange}
                                            accept=".csv"
                                            multiple
                                        />
                                        {files.length > 0 && (
                                            <div className="file-list">
                                                {files.map((f, i) => (
                                                    <span key={i} className="file-chip">
                                                        T{i + 1}: {f.name}
                                                    </span>
                                                ))}
                                            </div>
                                        )}
                                    </>
                                )}
                            </Col>
                            <Col md={5}>
                                <Button
                                    id="run-audit-btn"
                                    className="btn-audit w-100"
                                    onClick={runAudit}
                                    disabled={loading}
                                >
                                    {loading ? (
                                        <>
                                            <Spinner animation="border" size="sm" className="me-2" />
                                            Analyzing{mode === 'temporal' ? ' snapshots' : ''}...
                                        </>
                                    ) : (
                                        mode === 'static' ? "▶ Run Audit" : "▶ Run Temporal Analysis"
                                    )}
                                </Button>
                            </Col>
                        </Row>
                    </div>

                    {loading && (
                        <div className="loading-overlay">
                            <Spinner animation="border" variant="primary" />
                            <p>{mode === 'static'
                                ? 'Running anomaly detection pipeline...'
                                : 'Analyzing drift across snapshots...'
                            }</p>
                        </div>
                    )}

                    {results?.type === 'static' && !loading && (
                        <>
                            <Row className="g-3 mb-4">
                                <Col md={4}>
                                    <div className="stat-card total">
                                        <div className="stat-label">Total Flagged</div>
                                        <div className="stat-value">{staticUsers.length}</div>
                                    </div>
                                </Col>
                                <Col md={4}>
                                    <div className="stat-card high">
                                        <div className="stat-label">High Risk</div>
                                        <div className="stat-value">{highCount}</div>
                                    </div>
                                </Col>
                                <Col md={4}>
                                    <div className="stat-card medium">
                                        <div className="stat-label">Medium Risk</div>
                                        <div className="stat-value">{medCount}</div>
                                    </div>
                                </Col>
                            </Row>

                            <div className="results-card">
                                <div className="card-header-custom">
                                    <h3>Flagged Users</h3>
                                    <span style={{ fontSize: '0.8rem', color: '#94a3b8' }}>
                                        Sorted by anomaly score
                                    </span>
                                </div>
                                {staticUsers.length > 0 ? (
                                    <table className="results-table">
                                        <thead>
                                            <tr>
                                                <th style={{ width: '4%' }}>#</th>
                                                <th style={{ width: '22%' }}>Entity</th>
                                                <th style={{ width: '10%' }}>Score</th>
                                                <th style={{ width: '10%' }}>Risk</th>
                                                <th>Description</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {staticUsers.map((r, i) => (
                                                <tr key={r.name}>
                                                    <td style={{ color: '#94a3b8', fontWeight: 500 }}>{i + 1}</td>
                                                    <td><span className="entity-name">{r.name}</span></td>
                                                    <td>
                                                        <span className="score-value" style={{
                                                            color: r.level === 'HIGH' ? '#dc2626' : '#d97706'
                                                        }}>{r.score}</span>
                                                    </td>
                                                    <td>
                                                        <span className={`risk-badge ${r.level.toLowerCase()}`}>
                                                            {r.level}
                                                        </span>
                                                    </td>
                                                    <td><span className="description-text">{r.description}</span></td>
                                                </tr>
                                            ))}
                                        </tbody>
                                    </table>
                                ) : (
                                    <div className="empty-state">
                                        <div className="empty-icon">✅</div>
                                        <h4>All Clear</h4>
                                        <p>No anomalous users detected in this dataset.</p>
                                    </div>
                                )}
                            </div>
                        </>
                    )}

                    {results?.type === 'temporal' && !loading && (
                        <>
                            <Row className="g-3 mb-4">
                                <Col md={3}>
                                    <div className="stat-card total">
                                        <div className="stat-label">Snapshots</div>
                                        <div className="stat-value">{temporalStats.n_snapshots || 0}</div>
                                    </div>
                                </Col>
                                <Col md={3}>
                                    <div className="stat-card" style={{ borderLeft: '3px solid #3b82f6' }}>
                                        <div className="stat-label">Users Tracked</div>
                                        <div className="stat-value">{temporalStats.total_users || 0}</div>
                                    </div>
                                </Col>
                                <Col md={3}>
                                    <div className="stat-card high">
                                        <div className="stat-label">High Drift</div>
                                        <div className="stat-value">{temporalStats.high_drift || 0}</div>
                                    </div>
                                </Col>
                                <Col md={3}>
                                    <div className="stat-card medium">
                                        <div className="stat-label">Medium Drift</div>
                                        <div className="stat-value">{temporalStats.medium_drift || 0}</div>
                                    </div>
                                </Col>
                            </Row>

                            {snapshotInfo.length > 0 && (
                                <div className="upload-card snapshot-timeline mb-4">
                                    <h6 style={{ fontWeight: 700, marginBottom: '0.75rem', color: '#0f172a' }}>
                                        Snapshot Timeline
                                    </h6>
                                    <div className="timeline-row">
                                        {snapshotInfo.map((s, i) => (
                                            <React.Fragment key={s.id}>
                                                <div className="timeline-node">
                                                    <div className="timeline-dot" />
                                                    <div className="timeline-label">T{s.id}</div>
                                                    <div className="timeline-meta">{s.entities} users</div>
                                                    <div className="timeline-meta">{s.nodes} nodes</div>
                                                </div>
                                                {i < snapshotInfo.length - 1 && (
                                                    <div className="timeline-connector" />
                                                )}
                                            </React.Fragment>
                                        ))}
                                    </div>
                                </div>
                            )}

                            <div className="results-card">
                                <div className="card-header-custom">
                                    <h3>Privilege Drift Leaderboard</h3>
                                    <span style={{ fontSize: '0.8rem', color: '#94a3b8' }}>
                                        Users with highest privilege escalation
                                    </span>
                                </div>
                                {temporalUsers.length > 0 ? (
                                    <table className="results-table">
                                        <thead>
                                            <tr>
                                                <th style={{ width: '4%' }}>#</th>
                                                <th style={{ width: '20%' }}>Entity</th>
                                                <th style={{ width: '9%' }}>Static</th>
                                                <th style={{ width: '9%' }}>Drift</th>
                                                <th style={{ width: '9%' }}>Combined</th>
                                                <th style={{ width: '10%' }}>Drift Risk</th>
                                                <th style={{ width: '10%' }}>Trajectory</th>
                                                <th>Changes</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {temporalUsers.map((r, i) => (
                                                <tr key={r.name}>
                                                    <td style={{ color: '#94a3b8', fontWeight: 500 }}>{i + 1}</td>
                                                    <td><span className="entity-name">{r.name}</span></td>
                                                    <td>
                                                        <span className="score-value" style={{
                                                            color: r.static_level === 'HIGH' ? '#dc2626'
                                                                : r.static_level === 'MEDIUM' ? '#d97706' : '#94a3b8'
                                                        }}>{r.static_score}</span>
                                                    </td>
                                                    <td>
                                                        <span className="score-value" style={{
                                                            color: r.drift_level === 'HIGH' ? '#dc2626'
                                                                : r.drift_level === 'MEDIUM' ? '#d97706' : '#94a3b8'
                                                        }}>{r.drift_score}</span>
                                                    </td>
                                                    <td>
                                                        <span className="score-value" style={{
                                                            fontWeight: 800,
                                                            color: r.drift_level === 'HIGH' ? '#dc2626'
                                                                : r.drift_level === 'MEDIUM' ? '#d97706' : '#64748b'
                                                        }}>{r.temporal_score}</span>
                                                    </td>
                                                    <td>
                                                        <span className={`risk-badge ${r.drift_level.toLowerCase()}`}>
                                                            {r.drift_level}
                                                        </span>
                                                    </td>
                                                    <td>
                                                        <Sparkline trajectory={r.trajectory} />
                                                    </td>
                                                    <td>
                                                        <span className="description-text">
                                                            {r.policy_change > 0
                                                                ? `+${r.policy_change} policies`
                                                                : r.policy_change < 0
                                                                    ? `${r.policy_change} policies`
                                                                    : 'No change'}
                                                            {r.new_policies?.length > 0 && (
                                                                <span className="new-policies-list">
                                                                    {r.new_policies.slice(0, 3).map((p, j) => (
                                                                        <span key={j} className="policy-chip">{p}</span>
                                                                    ))}
                                                                    {r.new_policies.length > 3 && (
                                                                        <span className="policy-chip more">
                                                                            +{r.new_policies.length - 3} more
                                                                        </span>
                                                                    )}
                                                                </span>
                                                            )}
                                                        </span>
                                                    </td>
                                                </tr>
                                            ))}
                                        </tbody>
                                    </table>
                                ) : (
                                    <div className="empty-state">
                                        <div className="empty-icon">✅</div>
                                        <h4>No Significant Drift</h4>
                                        <p>No users showed abnormal privilege escalation across snapshots.</p>
                                    </div>
                                )}
                            </div>
                        </>
                    )}

                    {!results && !loading && (
                        <div className="upload-card" style={{ marginTop: '2rem' }}>
                            <div className="empty-state">
                                <div className="empty-icon">{mode === 'static' ? '🛡️' : '📈'}</div>
                                <h4>{mode === 'static' ? 'No Audit Running' : 'No Temporal Analysis Running'}</h4>
                                <p>{mode === 'static'
                                    ? 'Upload a CSV or GraphML file and click Run Audit to begin analysis.'
                                    : 'Upload 2 or more snapshot CSVs (e.g. snapshot_1.csv, snapshot_2.csv) to detect privilege drift over time.'
                                }</p>
                            </div>
                        </div>
                    )}
                </Col>
            </Row>
        </Container>
    );
}

export default Home;