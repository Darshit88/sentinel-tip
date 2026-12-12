require('dotenv').config();
const axios = require('axios');
const mysql = require('mysql2/promise');

async function ingestFeeds() {
  const db = await mysql.createConnection({
    host: process.env.DB_HOST,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME,
  });

  let inserted = 0;

  try {
    // 1. Fetch Live Botnet C2 IPs from Abuse.ch Feodo Tracker (No API key required)
    console.log('[*] Fetching live C2 IPs from Abuse.ch Feodo Tracker...');
    const feodoRes = await axios.get('https://feodotracker.abuse.ch/downloads/ipblocklist.json');
    const feodoIocs = (feodoRes.data || []).slice(0, 60);

    for (const item of feodoIocs) {
      if (!item.ip_address) continue;

      await db.execute(
        `INSERT INTO iocs (indicator, ioc_type, threat_type, malware_family, mitre_tactic, confidence_score, source)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE last_seen = CURRENT_TIMESTAMP, confidence_score = VALUES(confidence_score)`,
        [
          item.ip_address,
          'ip',
          'Botnet C2 Server',
          item.malware || 'Unknown Botnet',
          'Command and Control (TA0011)',
          95,
          'Abuse.ch Feodo Tracker',
        ]
      );
      inserted++;
    }

    // 2. Fetch Recent Malware URLs from Abuse.ch URLhaus (No API key required)
    console.log('[*] Fetching recent malware URLs from Abuse.ch URLhaus...');
    const urlhausRes = await axios.get('https://urlhaus.abuse.ch/downloads/json_recent/');
    const urlhausEntries = Object.values(urlhausRes.data || {}).flat().slice(0, 60);

    for (const item of urlhausEntries) {
      if (!item.url) continue;
      const cleanUrl = item.url.slice(0, 250);

      await db.execute(
        `INSERT INTO iocs (indicator, ioc_type, threat_type, malware_family, mitre_tactic, confidence_score, source)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE last_seen = CURRENT_TIMESTAMP, confidence_score = VALUES(confidence_score)`,
        [
          cleanUrl,
          'url',
          item.threat || 'Malware Distribution',
          (item.tags && item.tags[0]) || 'Malware Dropper',
          'Initial Access (TA0001)',
          90,
          'Abuse.ch URLhaus',
        ]
      );
      inserted++;
    }

    console.log(`[+] Successfully ingested/updated ${inserted} IOCs into MariaDB.`);
  } catch (err) {
    console.error('[-] Ingestion error:', err.message);
  } finally {
    await db.end();
  }
}

ingestFeeds();