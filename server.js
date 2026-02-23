// server.js - Tag Audit Crawler Backend
const express = require("express");
const cors = require("cors");
const { chromium } = require("playwright");
const { createClient } = require("@supabase/supabase-js");
require("dotenv").config();

const app = express();
const PORT = process.env.PORT || 3001;

// Supabase client
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_KEY
);

app.use(cors());
app.use(express.json());

// ============================================================
// TAG DETECTION PATTERNS
// ============================================================
const TAG_PATTERNS = {
  // --- Advertising ---
  "Facebook Pixel": {
    category: "Advertising",
    networkPatterns: [
      /facebook\.com\/tr/,
      /connect\.facebook\.net\/.*\/fbevents\.js/,
      /facebook\.com\/signals/,
    ],
    scriptPatterns: [/fbq\s*\(/, /fbevents\.js/],
    globalVars: ["fbq", "_fbq"],
  },
  "Google Ads": {
    category: "Advertising",
    networkPatterns: [
      /googleads\.g\.doubleclick\.net/,
      /google\.com\/pagead/,
      /googleadservices\.com\/pagead/,
    ],
    scriptPatterns: [/gtag\(\s*['"]event['"],\s*['"]conversion['"]/],
    globalVars: [],
  },
  "TikTok Pixel": {
    category: "Advertising",
    networkPatterns: [
      /analytics\.tiktok\.com/,
      /business-api\.tiktok\.com/,
    ],
    scriptPatterns: [/ttq\.load/, /ttq\.track/, /ttq\.page/],
    globalVars: ["ttq"],
  },
  "LinkedIn Insight": {
    category: "Advertising",
    networkPatterns: [
      /snap\.licdn\.com/,
      /linkedin\.com\/px/,
      /dc\.ads\.linkedin\.com/,
    ],
    scriptPatterns: [/_linkedin_data_partner_ids/, /lintrk/],
    globalVars: ["_linkedin_data_partner_ids", "lintrk"],
  },
  "Pinterest Tag": {
    category: "Advertising",
    networkPatterns: [
      /ct\.pinterest\.com/,
      /pintrk/,
    ],
    scriptPatterns: [/pintrk\s*\(/, /pinterest.*tag/i],
    globalVars: ["pintrk"],
  },
  "Microsoft/Bing Ads": {
    category: "Advertising",
    networkPatterns: [
      /bat\.bing\.com/,
      /clarity\.ms/,
    ],
    scriptPatterns: [/uetq/, /UET\s*tag/i],
    globalVars: ["uetq"],
  },
  "Twitter/X Pixel": {
    category: "Advertising",
    networkPatterns: [
      /static\.ads-twitter\.com/,
      /analytics\.twitter\.com/,
      /t\.co\/i\/adsct/,
    ],
    scriptPatterns: [/twq\s*\(/],
    globalVars: ["twq"],
  },
  "Snapchat Pixel": {
    category: "Advertising",
    networkPatterns: [
      /sc-static\.net\/scevent/,
      /tr\.snapchat\.com/,
    ],
    scriptPatterns: [/snaptr\s*\(/],
    globalVars: ["snaptr"],
  },
  "Amazon Ads": {
    category: "Advertising",
    networkPatterns: [
      /amazon-adsystem\.com/,
      /aax\.amazon/,
    ],
    scriptPatterns: [/amzn_assoc/],
    globalVars: [],
  },
  "Criteo": {
    category: "Advertising",
    networkPatterns: [
      /static\.criteo\.net/,
      /dis\.criteo\.com/,
    ],
    scriptPatterns: [/criteo_q/, /Criteo/],
    globalVars: ["criteo_q"],
  },

  // --- Analytics ---
  "Google Tag Manager": {
    category: "Tag Management",
    networkPatterns: [
      /googletagmanager\.com\/gtm\.js/,
      /googletagmanager\.com\/ns\.html/,
    ],
    scriptPatterns: [/GTM-[A-Z0-9]+/, /googletagmanager/],
    globalVars: ["google_tag_manager", "dataLayer"],
  },
  "Google Analytics 4 (GA4)": {
    category: "Analytics",
    networkPatterns: [
      /google-analytics\.com\/g\/collect/,
      /analytics\.google\.com/,
      /googletagmanager\.com\/gtag/,
      /gtag.*G-[A-Z0-9]+/,
    ],
    scriptPatterns: [/G-[A-Z0-9]{5,}/, /gtag\s*\(/],
    globalVars: ["gtag"],
  },
  "Universal Analytics (UA)": {
    category: "Analytics",
    networkPatterns: [
      /google-analytics\.com\/collect/,
      /google-analytics\.com\/analytics\.js/,
    ],
    scriptPatterns: [/UA-\d+-\d+/, /analytics\.js/],
    globalVars: ["ga"],
  },
  "Adobe Analytics": {
    category: "Analytics",
    networkPatterns: [
      /omtrdc\.net/,
      /2o7\.net/,
      /demdex\.net/,
    ],
    scriptPatterns: [/AppMeasurement/, /s_code/, /s\.t\(\)/],
    globalVars: ["s_account", "s_gi", "AppMeasurement"],
  },
  "Matomo/Piwik": {
    category: "Analytics",
    networkPatterns: [
      /matomo\.php/,
      /piwik\.php/,
    ],
    scriptPatterns: [/_paq\.push/, /matomo/i],
    globalVars: ["_paq"],
  },
  "Mixpanel": {
    category: "Analytics",
    networkPatterns: [
      /api\.mixpanel\.com/,
      /cdn\.mxpnl\.com/,
    ],
    scriptPatterns: [/mixpanel\.track/, /mixpanel\.init/],
    globalVars: ["mixpanel"],
  },
  "Segment": {
    category: "Analytics",
    networkPatterns: [
      /cdn\.segment\.com/,
      /api\.segment\.io/,
    ],
    scriptPatterns: [/analytics\.track/, /analytics\.identify/],
    globalVars: ["analytics"],
  },
  "Amplitude": {
    category: "Analytics",
    networkPatterns: [
      /amplitude\.com/,
      /cdn\.amplitude\.com/,
    ],
    scriptPatterns: [/amplitude\.getInstance/],
    globalVars: ["amplitude"],
  },
  "Heap": {
    category: "Analytics",
    networkPatterns: [
      /heapanalytics\.com/,
      /cdn\.heapanalytics\.com/,
    ],
    scriptPatterns: [/heap\.track/, /heap\.identify/],
    globalVars: ["heap"],
  },
  "Plausible": {
    category: "Analytics",
    networkPatterns: [
      /plausible\.io\/api/,
    ],
    scriptPatterns: [/plausible/],
    globalVars: [],
  },

  // --- UX & Heatmaps ---
  "Hotjar": {
    category: "UX & Heatmaps",
    networkPatterns: [
      /static\.hotjar\.com/,
      /hotjar\.com/,
    ],
    scriptPatterns: [/hj\s*\(/, /hotjar/i, /_hjSettings/],
    globalVars: ["hj", "_hjSettings"],
  },
  "Microsoft Clarity": {
    category: "UX & Heatmaps",
    networkPatterns: [
      /clarity\.ms/,
    ],
    scriptPatterns: [/clarity\s*\(/, /microsoft.*clarity/i],
    globalVars: ["clarity"],
  },
  "FullStory": {
    category: "UX & Heatmaps",
    networkPatterns: [
      /fullstory\.com/,
      /rs\.fullstory\.com/,
    ],
    scriptPatterns: [/FS\.identify/, /FS\.init/],
    globalVars: ["FS"],
  },
  "Lucky Orange": {
    category: "UX & Heatmaps",
    networkPatterns: [
      /luckyorange\.com/,
    ],
    scriptPatterns: [/luckyorange/i],
    globalVars: [],
  },
  "Mouseflow": {
    category: "UX & Heatmaps",
    networkPatterns: [
      /mouseflow\.com/,
    ],
    scriptPatterns: [/mouseflow/i, /_mfq/],
    globalVars: ["_mfq"],
  },

  // --- Consent & Privacy ---
  "Cookiebot": {
    category: "Consent",
    networkPatterns: [
      /consent\.cookiebot\.com/,
    ],
    scriptPatterns: [/Cookiebot/, /CookieConsent/],
    globalVars: ["Cookiebot", "CookieConsent"],
  },
  "OneTrust": {
    category: "Consent",
    networkPatterns: [
      /cdn\.cookielaw\.org/,
      /onetrust\.com/,
    ],
    scriptPatterns: [/OneTrust/, /OptanonWrapper/],
    globalVars: ["OneTrust", "OptanonWrapper"],
  },

  // --- CRM & Chat ---
  "HubSpot": {
    category: "CRM & Marketing",
    networkPatterns: [
      /js\.hs-scripts\.com/,
      /js\.hsforms\.net/,
      /track\.hubspot\.com/,
    ],
    scriptPatterns: [/HubSpot/, /hbspt/],
    globalVars: ["hbspt", "_hsq"],
  },
  "Intercom": {
    category: "Chat & Support",
    networkPatterns: [
      /widget\.intercom\.io/,
      /api-iam\.intercom\.io/,
    ],
    scriptPatterns: [/Intercom\s*\(/, /intercomSettings/],
    globalVars: ["Intercom", "intercomSettings"],
  },
  "Drift": {
    category: "Chat & Support",
    networkPatterns: [
      /js\.driftt\.com/,
      /drift\.com/,
    ],
    scriptPatterns: [/drift\.load/],
    globalVars: ["drift"],
  },
  "Zendesk": {
    category: "Chat & Support",
    networkPatterns: [
      /static\.zdassets\.com/,
      /zopim\.com/,
    ],
    scriptPatterns: [/zE\s*\(/, /zendesk/i],
    globalVars: ["zE", "$zopim"],
  },

  // --- A/B Testing ---
  "Google Optimize": {
    category: "A/B Testing",
    networkPatterns: [
      /optimize\.google\.com/,
      /googleoptimize\.com/,
    ],
    scriptPatterns: [/google_optimize/],
    globalVars: ["google_optimize"],
  },
  "Optimizely": {
    category: "A/B Testing",
    networkPatterns: [
      /cdn\.optimizely\.com/,
      /logx\.optimizely\.com/,
    ],
    scriptPatterns: [/optimizely/i],
    globalVars: ["optimizely"],
  },
  "VWO": {
    category: "A/B Testing",
    networkPatterns: [
      /dev\.visualwebsiteoptimizer\.com/,
    ],
    scriptPatterns: [/vwo_/, /VWO/],
    globalVars: ["_vwo_code"],
  },
};

// ============================================================
// CRAWLER ENGINE
// ============================================================
async function auditUrl(targetUrl, maxPages = 5) {
  const results = {
    url: targetUrl,
    startedAt: new Date().toISOString(),
    pagesAnalyzed: [],
    tagsFound: {},
    dataLayerEvents: [],
    networkRequests: [],
    errors: [],
    summary: {},
  };

  let browser;
  try {
    browser = await chromium.launch({
      headless: true,
      args: [
        "--no-sandbox",
        "--disable-setuid-sandbox",
        "--disable-dev-shm-usage",
        "--disable-gpu",
      ],
    });

    const context = await browser.newContext({
      userAgent:
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
      viewport: { width: 1920, height: 1080 },
    });

    // Collect internal links for multi-page crawl
    const visitedUrls = new Set();
    const urlsToVisit = [targetUrl];
    const baseUrl = new URL(targetUrl);

    let pageCount = 0;

    while (urlsToVisit.length > 0 && pageCount < maxPages) {
      const currentUrl = urlsToVisit.shift();
      if (visitedUrls.has(currentUrl)) continue;
      visitedUrls.add(currentUrl);
      pageCount++;

      console.log(`[${pageCount}/${maxPages}] Analyzing: ${currentUrl}`);

      try {
        const pageResult = await analyzePage(context, currentUrl, baseUrl);
        results.pagesAnalyzed.push(pageResult);

        // Merge tags
        for (const [tagName, tagData] of Object.entries(pageResult.tags)) {
          if (!results.tagsFound[tagName]) {
            results.tagsFound[tagName] = {
              ...tagData,
              foundOnPages: [currentUrl],
            };
          } else {
            results.tagsFound[tagName].foundOnPages.push(currentUrl);
            // Merge IDs
            if (tagData.ids) {
              results.tagsFound[tagName].ids = [
                ...new Set([
                  ...(results.tagsFound[tagName].ids || []),
                  ...tagData.ids,
                ]),
              ];
            }
          }
        }

        // Merge dataLayer events
        if (pageResult.dataLayer) {
          results.dataLayerEvents.push({
            page: currentUrl,
            events: pageResult.dataLayer,
          });
        }

        // Collect internal links
        for (const link of pageResult.internalLinks || []) {
          if (!visitedUrls.has(link) && !urlsToVisit.includes(link)) {
            urlsToVisit.push(link);
          }
        }
      } catch (pageError) {
        results.errors.push({
          page: currentUrl,
          error: pageError.message,
        });
      }
    }

    // Generate summary
    results.summary = generateSummary(results);
    results.completedAt = new Date().toISOString();
  } catch (error) {
    results.errors.push({ general: error.message });
  } finally {
    if (browser) await browser.close();
  }

  return results;
}

async function analyzePage(context, url, baseUrl) {
  const page = await context.newPage();
  const networkLog = [];
  const tagMatches = {};

  // Intercept all network requests
  page.on("request", (request) => {
    const reqUrl = request.url();
    networkLog.push({
      url: reqUrl,
      method: request.method(),
      resourceType: request.resourceType(),
      timestamp: Date.now(),
    });

    // Check against tag patterns
    for (const [tagName, patterns] of Object.entries(TAG_PATTERNS)) {
      for (const regex of patterns.networkPatterns) {
        if (regex.test(reqUrl)) {
          if (!tagMatches[tagName]) {
            tagMatches[tagName] = {
              category: patterns.category,
              detectedVia: [],
              ids: [],
              networkHits: 0,
            };
          }
          tagMatches[tagName].networkHits++;
          if (!tagMatches[tagName].detectedVia.includes("network")) {
            tagMatches[tagName].detectedVia.push("network");
          }
        }
      }
    }
  });

  try {
    await page.goto(url, {
      waitUntil: "networkidle",
      timeout: 30000,
    });

    // Wait extra time for delayed tags
    await page.waitForTimeout(3000);

    // Analyze page source for script patterns
    const pageContent = await page.content();
    for (const [tagName, patterns] of Object.entries(TAG_PATTERNS)) {
      for (const regex of patterns.scriptPatterns) {
        if (regex.test(pageContent)) {
          if (!tagMatches[tagName]) {
            tagMatches[tagName] = {
              category: patterns.category,
              detectedVia: [],
              ids: [],
              networkHits: 0,
            };
          }
          if (!tagMatches[tagName].detectedVia.includes("source")) {
            tagMatches[tagName].detectedVia.push("source");
          }
        }
      }
    }

    // Extract tag IDs from page source
    const idPatterns = {
      "Google Tag Manager": /GTM-([A-Z0-9]+)/g,
      "Google Analytics 4 (GA4)": /G-([A-Z0-9]+)/g,
      "Universal Analytics (UA)": /UA-(\d+-\d+)/g,
      "Facebook Pixel": /fbq\s*\(\s*['"]init['"]\s*,\s*['"](\d+)['"]/g,
      "TikTok Pixel": /ttq\.load\s*\(\s*['"]([A-Z0-9]+)['"]/g,
      "HubSpot": /hs-scripts\.com\/(\d+)/g,
      "Hotjar": /_hjSettings\s*=\s*\{[^}]*hjid\s*:\s*(\d+)/g,
    };

    for (const [tagName, regex] of Object.entries(idPatterns)) {
      let match;
      const tempRegex = new RegExp(regex.source, regex.flags);
      while ((match = tempRegex.exec(pageContent)) !== null) {
        if (tagMatches[tagName]) {
          tagMatches[tagName].ids.push(match[1]);
        }
      }
    }

    // Check global JavaScript variables
    const globalVarResults = await page.evaluate((tagPatterns) => {
      const found = {};
      for (const [tagName, patterns] of Object.entries(tagPatterns)) {
        for (const varName of patterns.globalVars) {
          if (typeof window[varName] !== "undefined") {
            if (!found[tagName]) found[tagName] = [];
            found[tagName].push(varName);
          }
        }
      }
      return found;
    }, TAG_PATTERNS);

    for (const [tagName, vars] of Object.entries(globalVarResults)) {
      if (!tagMatches[tagName]) {
        tagMatches[tagName] = {
          category: TAG_PATTERNS[tagName].category,
          detectedVia: [],
          ids: [],
          networkHits: 0,
        };
      }
      if (!tagMatches[tagName].detectedVia.includes("global_var")) {
        tagMatches[tagName].detectedVia.push("global_var");
      }
    }

    // Extract dataLayer contents
    const dataLayer = await page.evaluate(() => {
      if (typeof window.dataLayer !== "undefined" && Array.isArray(window.dataLayer)) {
        return window.dataLayer.map((item) => {
          try {
            return JSON.parse(JSON.stringify(item));
          } catch {
            return { event: item.event || "unknown", note: "Could not serialize" };
          }
        });
      }
      return null;
    });

    // Collect internal links
    const internalLinks = await page.evaluate((baseHost) => {
      const links = Array.from(document.querySelectorAll("a[href]"));
      return links
        .map((a) => {
          try {
            const url = new URL(a.href);
            if (url.hostname === baseHost && url.protocol.startsWith("http")) {
              return url.origin + url.pathname;
            }
          } catch {}
          return null;
        })
        .filter(Boolean)
        .filter((v, i, a) => a.indexOf(v) === i)
        .slice(0, 20);
    }, baseUrl.hostname);

    await page.close();

    return {
      url,
      tags: tagMatches,
      dataLayer,
      internalLinks,
      networkRequestsCount: networkLog.length,
      timestamp: new Date().toISOString(),
    };
  } catch (error) {
    await page.close();
    throw error;
  }
}

function generateSummary(results) {
  const tags = Object.entries(results.tagsFound);
  const categories = {};

  for (const [name, data] of tags) {
    if (!categories[data.category]) {
      categories[data.category] = [];
    }
    categories[data.category].push(name);
  }

  // Health checks
  const issues = [];
  const recommendations = [];

  // Check for GTM
  const hasGTM = tags.some(([name]) => name === "Google Tag Manager");
  if (!hasGTM) {
    issues.push("No Google Tag Manager detected. Consider implementing GTM for centralized tag management.");
  }

  // Check for GA4
  const hasGA4 = tags.some(([name]) => name === "Google Analytics 4 (GA4)");
  const hasUA = tags.some(([name]) => name === "Universal Analytics (UA)");
  if (!hasGA4 && !hasUA) {
    issues.push("No Google Analytics detected. You have no web analytics tracking.");
  } else if (hasUA && !hasGA4) {
    issues.push("Universal Analytics detected but no GA4. UA is deprecated — migrate to GA4 immediately.");
  }

  // Check for consent
  const hasConsent = tags.some(
    ([name]) => name === "Cookiebot" || name === "OneTrust"
  );
  if (!hasConsent && tags.length > 2) {
    issues.push("No consent management platform detected. Required for GDPR/ePrivacy compliance.");
  }

  // Check for Facebook CAPI hint
  const hasFB = tags.some(([name]) => name === "Facebook Pixel");
  if (hasFB) {
    recommendations.push(
      "Facebook Pixel detected. Consider implementing Conversions API (CAPI) for server-side tracking and better match rates."
    );
  }

  // Duplicate pixel check
  for (const [name, data] of tags) {
    if (data.ids && data.ids.length > 1) {
      issues.push(
        `Multiple IDs found for ${name}: ${data.ids.join(", ")}. Verify this is intentional.`
      );
    }
  }

  return {
    totalTagsFound: tags.length,
    categories,
    pagesAnalyzed: results.pagesAnalyzed.length,
    issues,
    recommendations,
    score: calculateScore(tags, issues),
  };
}

function calculateScore(tags, issues) {
  let score = 50; // Base score

  // Points for having tags
  if (tags.some(([n]) => n === "Google Tag Manager")) score += 15;
  if (tags.some(([n]) => n === "Google Analytics 4 (GA4)")) score += 15;
  if (tags.some(([n]) => n.includes("Consent") || n === "Cookiebot" || n === "OneTrust")) score += 10;
  if (tags.some(([n]) => n === "Facebook Pixel")) score += 5;
  if (tags.some(([n]) => n === "Hotjar" || n === "Microsoft Clarity")) score += 5;

  // Deductions for issues
  score -= issues.length * 5;

  return Math.max(0, Math.min(100, score));
}

// ============================================================
// API ROUTES
// ============================================================

// Health check
app.get("/", (req, res) => {
  res.json({ status: "ok", service: "Tag Audit Crawler" });
});

// Launch audit
app.post("/api/audit", async (req, res) => {
  const { url, maxPages = 5, userId } = req.body;

  if (!url) {
    return res.status(400).json({ error: "URL is required" });
  }

  // Validate URL
  try {
    new URL(url);
  } catch {
    return res.status(400).json({ error: "Invalid URL format" });
  }

  // Create audit record in Supabase
  let auditId;
  try {
    const { data, error } = await supabase
      .from("audits")
      .insert({
        url,
        status: "running",
        user_id: userId || null,
        max_pages: maxPages,
      })
      .select("id")
      .single();

    if (error) throw error;
    auditId = data.id;
  } catch (dbError) {
    console.error("DB Error:", dbError);
    return res.status(500).json({ error: "Failed to create audit record" });
  }

  // Return immediately, process in background
  res.json({ auditId, status: "running" });

  // Run audit in background
  try {
    const results = await auditUrl(url, maxPages);

    await supabase
      .from("audits")
      .update({
        status: "completed",
        results,
        completed_at: new Date().toISOString(),
      })
      .eq("id", auditId);

    console.log(`Audit ${auditId} completed successfully`);
  } catch (error) {
    console.error(`Audit ${auditId} failed:`, error);
    await supabase
      .from("audits")
      .update({
        status: "failed",
        results: { error: error.message },
        completed_at: new Date().toISOString(),
      })
      .eq("id", auditId);
  }
});

// Get audit status/results
app.get("/api/audit/:id", async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("audits")
      .select("*")
      .eq("id", req.params.id)
      .single();

    if (error) throw error;
    if (!data) return res.status(404).json({ error: "Audit not found" });

    res.json(data);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// List audits
app.get("/api/audits", async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("audits")
      .select("id, url, status, created_at, completed_at, results->summary")
      .order("created_at", { ascending: false })
      .limit(50);

    if (error) throw error;
    res.json(data);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ============================================================
// START SERVER
// ============================================================
app.listen(PORT, () => {
  console.log(`Tag Audit Crawler running on port ${PORT}`);
});
