require('dotenv').config();
const express = require('express');
const mysql = require('mysql2/promise');
const cors = require('cors');
const axios = require('axios');
const { exec } = require('child_process');

const app = express();
app.use(cors());
app.use(express.json({ limit: '5mb' }));

const pool = mysql.createPool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  waitForConnections: true,
  connectionLimit: 10,
});

// Helper: Extract IPs, URLs, Domains, SHA-256, and MD5 hashes from raw log text
function extractArtifacts(rawLogs) {
  const ipRegex = /\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/g;
  const urlRegex = /https?:\/\/[^\s"'<>]+/gi;
  const domainRegex = /\b(?:[a-zA-Z0-9-]+\.)+(?:[a-zA-Z]{2,10})\b/gi;
  const sha256Regex = /\b[A-Fa-f0-9]{64}\b/g;
  const md5Regex = /\b[A-Fa-f0-9]{32}\b/g;

  const ips = [...new Set(rawLogs.match(ipRegex) || [])];
  const urls = [...new Set(rawLogs.match(urlRegex) || [])];
  const domains = [...new Set((rawLogs.match(domainRegex) || []).map((d) => d.toLowerCase()))];
  const sha256s = [...new Set((rawLogs.match(sha256Regex) || []).map((h) => h.toLowerCase()))];
  const md5s = [...new Set((rawLogs.match(md5Regex) || []).map((h) => h.toLowerCase()))];

  return [...new Set([...ips, ...urls, ...domains, ...sha256s, ...md5s])];
}

// Helper: Correlate extracted observables against MariaDB IOCs and raise alerts
async function correlateAndAlert(extracted) {
  if (extracted.length === 0) {
    return { extractedCount: 0, matches: [] };
  }

  const placeholders = extracted.map(() => '?').join(',');
  const [matches] = await pool.query(
    `SELECT * FROM iocs WHERE indicator IN (${placeholders}) ORDER BY confidence_score DESC`,
    extracted
  );

  for (const match of matches) {
    if (match.confidence_score >= 80) {
      const severity = match.confidence_score >= 95 ? 'Critical' : 'High';
      await pool.query(
        `INSERT INTO alerts (title, matched_indicator, severity, mitre_technique)
         VALUES (?, ?, ?, ?)`,
        [
          `Detected ${match.malware_family} (${match.threat_type}) traffic`,
          match.indicator,
          severity,
          match.mitre_tactic,
        ]
      );
    }
  }

  return {
    extractedCount: extracted.length,
    matches,
  };
}

// 1. Dashboard KPIs (Total IOCs, Active Alerts, Avg MTTD & MTTR in minutes)
app.get('/api/metrics', async (req, res) => {
  try {
    const [[{ totalIocs }]] = await pool.query('SELECT COUNT(*) AS totalIocs FROM iocs');
    const [[{ openAlerts }]] = await pool.query(
      "SELECT COUNT(*) AS openAlerts FROM alerts WHERE status IN ('New', 'Investigating')"
    );
    const [[{ avgMttd }]] = await pool.query(
      'SELECT ROUND(AVG(TIMESTAMPDIFF(SECOND, detected_at, acknowledged_at)) / 60, 1) AS avgMttd FROM alerts WHERE acknowledged_at IS NOT NULL'
    );
    const [[{ avgMttr }]] = await pool.query(
      'SELECT ROUND(AVG(TIMESTAMPDIFF(SECOND, detected_at, resolved_at)) / 60, 1) AS avgMttr FROM alerts WHERE resolved_at IS NOT NULL'
    );

    res.json({
      totalIocs,
      openAlerts,
      avgMttd: avgMttd || 0,
      avgMttr: avgMttr || 0,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 2. Search / List IOCs
app.get('/api/iocs', async (req, res) => {
  const { q } = req.query;
  try {
    if (q) {
      const [rows] = await pool.query(
        'SELECT * FROM iocs WHERE indicator LIKE ? OR malware_family LIKE ? ORDER BY confidence_score DESC LIMIT 50',
        [`%${q}%`, `%${q}%`]
      );
      return res.json(rows);
    }
    const [rows] = await pool.query('SELECT * FROM iocs ORDER BY last_seen DESC LIMIT 50');
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 3. Bulk Log Correlation Engine (Paste or Upload Logs -> Match Against IOC DB)
app.post('/api/correlate', async (req, res) => {
  const { rawLogs } = req.body;
  if (!rawLogs) return res.status(400).json({ error: 'No log content provided' });

  try {
    const extracted = extractArtifacts(rawLogs);
    const result = await correlateAndAlert(extracted);
    res.json(result);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 4. Get & Update SOC Triage Alerts (Tracks MTTD & MTTR automatically)
app.get('/api/alerts', async (req, res) => {
  try {
    const [rows] = await pool.query('SELECT * FROM alerts ORDER BY detected_at DESC');
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch('/api/alerts/:id', async (req, res) => {
  const { id } = req.params;
  const { status, analyst_notes } = req.body;

  try {
    let timeClause = '';
    if (status === 'Investigating') {
      timeClause = ', acknowledged_at = COALESCE(acknowledged_at, CURRENT_TIMESTAMP)';
    } else if (['Contained', 'False Positive', 'Closed'].includes(status)) {
      timeClause =
        ', acknowledged_at = COALESCE(acknowledged_at, CURRENT_TIMESTAMP), resolved_at = CURRENT_TIMESTAMP';
    }

    await pool.query(
      `UPDATE alerts SET status = ?, analyst_notes = ? ${timeClause} WHERE id = ?`,
      [status, analyst_notes || '', id]
    );
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 5. Live Local Host Telemetry Scan (Runs netstat + DNS cache on host machine)
app.get('/api/scan-host', (req, res) => {
  exec('netstat -ano && ipconfig /displaydns', { maxBuffer: 1024 * 1024 * 5 }, async (err, stdout) => {
    if (err && !stdout) {
      return res.status(500).json({ error: 'Failed to collect host telemetry' });
    }

    try {
      const extracted = extractArtifacts(stdout);
      const result = await correlateAndAlert(extracted);
      res.json({
        ...result,
        rawLogs: stdout.slice(0, 6000),
      });
    } catch (dbErr) {
      res.status(500).json({ error: dbErr.message });
    }
  });
});

// 6. Live VirusTotal On-Demand Enrichment
app.get('/api/enrich/:indicator', async (req, res) => {
  const indicator = decodeURIComponent(req.params.indicator);
  if (!process.env.VT_API_KEY) {
    return res.status(400).json({ error: 'VT_API_KEY not configured in .env' });
  }

  try {
    const isIp = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(indicator);
    const isHash = /^[a-fA-F0-9]{32,64}$/.test(indicator);
    const endpoint = isIp
      ? `https://www.virustotal.com/api/v3/ip_addresses/${indicator}`
      : isHash
      ? `https://www.virustotal.com/api/v3/files/${indicator}`
      : `https://www.virustotal.com/api/v3/domains/${indicator}`;

    const vtRes = await axios.get(endpoint, {
      headers: { 'x-apikey': process.env.VT_API_KEY },
    });

    const stats = vtRes.data.data.attributes.last_analysis_stats;
    res.json({
      indicator,
      malicious: stats.malicious,
      suspicious: stats.suspicious,
      harmless: stats.harmless,
      reputation: vtRes.data.data.attributes.reputation || 0,
    });
  } catch (err) {
    res.status(500).json({ error: 'VirusTotal lookup failed or rate-limited' });
  }
});

// 7. Export All IOCs as Industry-Standard STIX 2.1 Bundle JSON
app.get('/api/export/stix', async (req, res) => {
  try {
    const [rows] = await pool.query('SELECT * FROM iocs ORDER BY confidence_score DESC LIMIT 200');
    const stixObjects = rows.map((row) => {
      let pattern = `[domain-name:value = '${row.indicator}']`;
      if (row.ioc_type === 'ip') pattern = `[ipv4-addr:value = '${row.indicator}']`;
      if (row.ioc_type === 'url') pattern = `[url:value = '${row.indicator}']`;
      if (row.ioc_type === 'sha256') pattern = `[file:hashes.'SHA-256' = '${row.indicator}']`;
      if (row.ioc_type === 'md5') pattern = `[file:hashes.MD5 = '${row.indicator}']`;

      return {
        type: 'indicator',
        spec_version: '2.1',
        id: `indicator--00000000-0000-4000-8000-${String(row.id).padStart(12, '0')}`,
        created: new Date(row.first_seen).toISOString(),
        modified: new Date(row.last_seen).toISOString(),
        name: `${row.malware_family} (${row.threat_type})`,
        pattern,
        pattern_type: 'stix',
        valid_from: new Date(row.first_seen).toISOString(),
        confidence: row.confidence_score,
      };
    });

    res.setHeader('Content-Disposition', 'attachment; filename="sentinel-tip-stix2.1.json"');
    res.json({
      type: 'bundle',
      id: 'bundle--sentinel-tip-export',
      objects: stixObjects,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 8. Dynamic Sample Logs Generator (Uses live IOCs from MariaDB for demos)
app.get('/api/sample-logs', async (req, res) => {
  try {
    const [iocs] = await pool.query('SELECT indicator, ioc_type FROM iocs ORDER BY RAND() LIMIT 4');
    const now = new Date().toISOString();

    const lines = [
      `${now} FW-CORE-01 ALLOW TCP 10.20.5.14:50211 -> 142.250.190.78:443 bytes=1240`,
      `${now} DNS-SRV-01 QUERY 10.20.12.88 A github.com response=140.82.121.4`,
    ];

    iocs.forEach((item, idx) => {
      if (item.ioc_type === 'ip') {
        lines.push(`${now} FW-EDGE-01 ALLOW TCP 10.20.5.14:${51890 + idx} -> ${item.indicator}:443 bytes=9420`);
      } else if (item.ioc_type === 'domain' || item.ioc_type === 'url') {
        lines.push(`${now} PROXY-01 GET ${item.indicator} user_agent="Mozilla/5.0" status=200`);
      } else {
        lines.push(`${now} EDR-FIN-PC04 FILE_WRITE path=C:\\ProgramData\\payload_${idx}.exe sha256=${item.indicator}`);
      }
    });

    res.json({ sampleLogs: lines.join('\n') });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.listen(process.env.PORT || 5000, () => {
  console.log(`[+] SentinelTIP API running on http://localhost:${process.env.PORT || 5000}`);
});