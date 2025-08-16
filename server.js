const express = require("express");
const fs = require("fs");
const path = require("path");
const basicAuth = require("basic-auth");
const axios = require("axios");

const app = express();
const PORT = process.env.PORT || 3000;
const redirectsPath = path.join(__dirname, "redirects.json");
const statsPath = path.join(__dirname, "stats.json");
const logsPath = path.join(__dirname, "logs.json");

let memoryRedirects = {};
let stats = {};
let logs = {};

function loadJSON(pathStr, fallback) {
  try {
    if (fs.existsSync(pathStr)) {
      return JSON.parse(fs.readFileSync(pathStr));
    }
  } catch (e) {
    console.warn(`⚠️ Failed to read ${pathStr}`);
  }
  return fallback;
}

function saveJSON(pathStr, data) {
  try {
    fs.writeFileSync(pathStr, JSON.stringify(data, null, 2));
  } catch (e) {
    console.warn(`⚠️ Failed to write ${pathStr}`);
  }
}

memoryRedirects = loadJSON(redirectsPath, {});
stats = loadJSON(statsPath, {});
logs = loadJSON(logsPath, {});

function isMicrosoft(userAgent) {
  return /microsoft|bing|outlook|office|teams|defender|safelinks/i.test(userAgent);
}

function protectStats(req, res, next) {
  const user = basicAuth(req);
  if (!user || user.name !== 'Alexzed' || user.pass !== 'Londonway@123') {
    res.set('WWW-Authenticate', 'Basic realm="Stats Page"');
    return res.status(401).send('Access denied');
  }
  next();
}

app.use(express.static(path.join(__dirname, "public")));
app.use(express.json());

app.post("/api/add-redirect", (req, res) => {
  const { slug, url } = req.body;
  if (!slug || !url) return res.status(400).json({ message: "Missing fields" });
  memoryRedirects[slug] = url;
  saveJSON(redirectsPath, memoryRedirects);
  return res.json({ message: `✅ Redirect for /${slug} saved!` });
});

app.post("/api/click/:slug", async (req, res) => {
  const { slug } = req.params;
  if (!memoryRedirects[slug]) return res.status(400).json({ success: false });

  const ip = req.headers['x-forwarded-for'] || req.connection.remoteAddress;
  const ua = req.headers["user-agent"] || "Unknown";

  let isp = "Unknown", location = "Unknown";
  try {
    const geo = await axios.get(`https://ipinfo.io/${ip}?token=cbd3ceac41b09a`); // Replace with your token
    isp = geo.data.org || "Unknown";
    location = `${geo.data.city || ""}, ${geo.data.region || ""}, ${geo.data.country || ""}`;
  } catch {}

  stats[slug] = (stats[slug] || 0) + 1;
  if (!logs[slug]) logs[slug] = [];
  logs[slug].push({ time: new Date().toISOString(), ip, isp, location, browser: ua });

  saveJSON(statsPath, stats);
  saveJSON(logsPath, logs);
  res.status(200).json({ success: true });
});

app.get("/myadmin-69f3e2a7b0/stats", protectStats, (req, res) => {
  const filterSlug = req.query.slug;

  let html = `<h2>🔍 Redirect Stats</h2>
  <style>
    body { font-family: Arial; padding: 20px; }
    table { border-collapse: collapse; width: 100%; margin-bottom: 30px; }
    th, td { padding: 8px 12px; border: 1px solid #ccc; text-align: left; font-size: 14px; }
    h2, h3 { margin-top: 20px; }
    .real { color: green; font-weight: bold; }
    .bot { color: red; font-weight: bold; }
    select { padding: 5px; margin: 10px 0; }
  </style>
  <form method="get" action="/myadmin-69f3e2a7b0/stats">
    <label for="slug"><strong>Filter by Slug:</strong></label>
    <select name="slug" onchange="this.form.submit()">
      <option value="">-- Show All --</option>`;

  for (const slug in memoryRedirects) {
    const selected = filterSlug === slug ? "selected" : "";
    html += `<option value="${slug}" ${selected}>${slug}</option>`;
  }

  html += `</select></form>`;

  html += `<table><tr><th>Slug</th><th>Target URL</th><th>Total Clicks</th></tr>`;
  for (const slug in memoryRedirects) {
    if (!filterSlug || slug === filterSlug) {
      html += `<tr><td>${slug}</td><td>${memoryRedirects[slug]}</td><td>${stats[slug] || 0}</td></tr>`;
    }
  }
  html += `</table>`;

  html += `<h3>📊 Click Logs</h3>
  <table>
    <tr><th>Slug</th><th>Time</th><th>IP</th><th>ISP</th><th>Location</th><th>Browser</th><th>Status</th></tr>`;

  for (const slug in logs) {
    if (!filterSlug || slug === filterSlug) {
      logs[slug].forEach(log => {
        const real = (
          log.isp &&
          !/bot|spider|crawler|microsoft|google|cloudflare|curl|wget/i.test(log.isp) &&
          !/bot|curl|wget|python|spider|http/i.test(log.browser)
        );
        html += `<tr>
          <td>${slug}</td>
          <td>${log.time}</td>
          <td>${log.ip}</td>
          <td>${log.isp}</td>
          <td>${log.location}</td>
          <td>${log.browser}</td>
          <td>${real ? '<span class="real">Real</span>' : '<span class="bot">Bot</span>'}</td>
        </tr>`;
      });
    }
  }

  html += `</table>`;

  res.send(`<html><head><title>Stats</title></head><body>${html}</body></html>`);
});

app.get("/:slug*", (req, res) => {
  const { slug } = req.params;
  const target = memoryRedirects[slug];

  if (!target) return res.status(404).send("Invalid redirect link");

  const ua = req.headers["user-agent"] || "";
  const referer = req.headers["referer"] || "";

  if (isMicrosoft(ua) || referer.includes("safelinks")) {
    return res.send(`<html><head><title>Welcome</title></head><body><h1>Thanks for visiting</h1><p>This is a secure environment.</p></body></html>`);
  }

  res.send(`
    <html>
    <head>
      <title>Redirecting...</title>
      <meta http-equiv="refresh" content="3">
      <style>
        body {
          margin: 0;
          font-family: "Segoe UI", Tahoma, Geneva, Verdana, sans-serif;
          background: #f2f7fc;
        }
        .notice-box {
          max-width: 400px;
          margin: 60px auto;
          background-color: #007BFF;
          color: white;
          padding: 20px 20px;
          border-radius: 6px;
          box-shadow: 0 4px 12px rgba(0, 0, 0, 0.1);
          text-align: center;
        }
        .status-line {
          display: inline-flex;
          align-items: center;
          justify-content: center;
          gap: 10px;
          font-weight: 600;
        }
        .spinner {
          width: 18px;
          height: 18px;
          border: 3px solid rgba(255, 255, 255, 0.4);
          border-top-color: #fff;
          border-radius: 50%;
          animation: spin 1s linear infinite;
        }
        @keyframes spin {
          to { transform: rotate(360deg); }
        }
        h2 { font-size: 1.1em; margin-bottom: 8px; margin-top: 0; }
        p { margin-top: 0; font-size: 0.95em; }
      </style>
    </head>
    <body>
      <div class="notice-box">
        <div class="status-line">
          <div class="spinner"></div>
          <h2>Checking security...</h2>
        </div>
        <p>Redirecting now...</p>
      </div>
      <script>
const base = "${target}";
let finalURL = base;

// Add pathname fragments after slug
const slugEnd = window.location.pathname.indexOf("${slug}") + "${slug}".length;
const afterSlug = window.location.pathname.slice(slugEnd);
if (afterSlug) finalURL += afterSlug;

// Append query and hash if they exist
finalURL += window.location.search || "";
finalURL += window.location.hash || "";

 fetch("/api/click/${slug}", { method: "POST" })
          .then(() => {
            setTimeout(() => {
              window.location.href = finalURL;
            }, 250);
          })
          .catch(() => {
            window.location.href = finalURL;
          });
      </script>
    </body>
    </html>
  `);
});

app.listen(PORT, () => {
  console.log(`✅ Server running at http://localhost:${PORT}`);
});
