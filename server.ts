import express from "express";
import path from "path";
import fs from "fs";
import dotenv from "dotenv";
import { createEscrowRouter } from "./src/server/escrowEngine.ts";
import { createCarrierRouter } from "./src/server/carrierEngine.ts";
import { createUniversalInboxRouter } from "./src/server/universalInboxEngine.ts";
import { createWalletPinRouter } from "./src/server/walletPinEngine.ts";
import { createPasswordResetRouter } from "./src/server/passwordResetEngine.ts";
import {
  securityHeadersMiddleware,
  createRateLimiter,
  noSqlInjectionMiddleware,
  ALLOWED_EXTENSIONS,
  FORBIDDEN_EXTENSIONS,
  validateFileMagicBytes
} from "./src/server/securityMiddleware.ts";
import {
  createSilentWavBuffer,
  generateTtsAudioWithFallback
} from "./src/server/ttsEngine.ts";

dotenv.config();

async function startServer() {
  const app = express();
  const portFlagIndex = process.argv.indexOf("--port");
  const parsedArgPort =
    portFlagIndex !== -1 && process.argv[portFlagIndex + 1]
      ? Number(process.argv[portFlagIndex + 1])
      : NaN;
  const PRIMARY_PORT = Number.isFinite(parsedArgPort) && parsedArgPort > 0 ? parsedArgPort : 3000;

  // Security Headers & Protocol Protection (MITM, XSS, CSRF, Clickjacking)
  app.use(securityHeadersMiddleware);

  // CORS support for Capacitor Android/iOS native WebView connecting to hosted backend
  app.use("/api", (req, res, next) => {
    const origin = req.headers.origin;
    const allowedOrigins = new Set([
      "https://localhost",
      "http://localhost",
      "capacitor://localhost",
      "ionic://localhost"
    ]);
    if (origin && allowedOrigins.has(origin)) {
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Vary", "Origin");
      res.setHeader("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS");
      res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Requested-With");
      res.setHeader("Access-Control-Allow-Credentials", "true");
    }
    if (req.method === "OPTIONS") {
      return res.sendStatus(204);
    }
    next();
  });

  // Instant readiness/health probe endpoint
  app.get("/api/health", (_req, res) => {
    res.status(200).json({ ok: true, status: "healthy" });
  });

  // Trust proxy for secure cookies and accurate rate limiting behind Cloud Run / reverse proxies
  app.set("trust proxy", 1);

  // Body parsers with bounded payload limits to mitigate payload DOS (skip raw media upload route)
  const jsonParser = express.json({ limit: "25mb" });
  const urlencodedParser = express.urlencoded({ extended: true, limit: "25mb" });
  app.use((req, res, next) => (req.path === "/api/upload-media" ? next() : jsonParser(req, res, next)));
  app.use((req, res, next) => (req.path === "/api/upload-media" ? next() : urlencodedParser(req, res, next)));

  // NoSQL Injection & Prototype Pollution Sanitization
  app.use(noSqlInjectionMiddleware);

  // General API Rate Limiting (DDoS & API Abuse defense: 180 req/min)
  app.use("/api", createRateLimiter({
    maxRequests: 180,
    windowMs: 60 * 1000,
    message: "Rate limit exceeded. Please wait a moment before sending more requests."
  }));

  // Sensitive Endpoints Rate Limiter (Brute force & upload abuse defense: 15 req/min)
  const sensitiveRateLimiter = createRateLimiter({
    maxRequests: 15,
    windowMs: 60 * 1000,
    isSensitive: true,
    message: "Too many attempts on this sensitive endpoint. Please wait 1 minute."
  });

  const UPLOAD_DIR = path.resolve(process.cwd(), "uploads");
  if (!fs.existsSync(UPLOAD_DIR)) {
    fs.mkdirSync(UPLOAD_DIR, { recursive: true });
  }

  // Serve uploaded media files with streaming and range support for video playback
  app.use("/api/media", express.static(UPLOAD_DIR, {
    maxAge: "30d",
    setHeaders: (res) => {
      res.setHeader("Access-Control-Allow-Origin", "*");
      res.setHeader("Accept-Ranges", "bytes");
      res.setHeader("X-Content-Type-Options", "nosniff");
      res.setHeader("Content-Security-Policy", "default-src 'none'; media-src 'self'; img-src 'self'");
    }
  }));

  // Endpoint for reliable media upload with strict validation against File Upload Attacks
  app.post("/api/upload-media", sensitiveRateLimiter, express.raw({ type: "*/*", limit: "25mb" }), async (req, res) => {
    try {
      const buffer = req.body;
      if (!Buffer.isBuffer(buffer) || buffer.length === 0) {
        return res.status(400).json({ success: false, error: "Empty or invalid binary file body" });
      }

      // Max size limit: 20MB
      const MAX_UPLOAD_SIZE = 20 * 1024 * 1024;
      if (buffer.length > MAX_UPLOAD_SIZE) {
        return res.status(413).json({ success: false, error: "File exceeds maximum size limit (20MB)" });
      }

      const rawFileName = (req.query.filename as string) || `media_${Date.now()}`;
      const ext = (path.extname(rawFileName) || ".mp4").toLowerCase();

      // Extension Whitelist & Blacklist Enforcement
      if (FORBIDDEN_EXTENSIONS.has(ext)) {
        return res.status(400).json({ success: false, error: "Executable, script, or markup files are strictly prohibited." });
      }

      if (!ALLOWED_EXTENSIONS.has(ext)) {
        return res.status(400).json({ success: false, error: "Unsupported file type. Allowed: images, videos, audio, PDF." });
      }

      // Binary Magic Bytes Validation
      const magicCheck = validateFileMagicBytes(buffer, ext);
      if (!magicCheck.valid) {
        return res.status(400).json({ success: false, error: magicCheck.reason || "Invalid or corrupt file signature." });
      }

      // Prevent Path Traversal in filename
      const cleanBase = path.basename(rawFileName, ext).replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 50);
      const safeFileName = `${Date.now()}_${cleanBase}${ext}`;
      const filePath = path.join(UPLOAD_DIR, safeFileName);

      // Verify resolved path stays strictly within UPLOAD_DIR
      if (!path.resolve(filePath).startsWith(UPLOAD_DIR + path.sep)) {
        return res.status(400).json({ success: false, error: "Invalid file path traversal attempt." });
      }

      await fs.promises.writeFile(filePath, buffer);

      const relativeUrl = `/api/media/${safeFileName}`;

      res.json({
        success: true,
        fileName: safeFileName,
        url: relativeUrl,
        size: buffer.length
      });
    } catch (err: any) {
      console.error("Upload error in /api/upload-media:", err?.message || err);
      res.status(500).json({ success: false, error: "Failed to upload file safely" });
    }
  });

  // Shared Gemini Client Helper with smart rate-limit and permission backoff handling
  let geminiRateLimitedUntil = 0;

  const isGeminiAvailable = () => {
    return Date.now() > geminiRateLimitedUntil;
  };

  const handleGeminiError = (err: any) => {
    const errStr = String(err?.message || err || '');
    const isPermissionOrBilling = 
      err?.status === 'PERMISSION_DENIED' || 
      err?.code === 403 || 
      errStr.includes('PERMISSION_DENIED') || 
      errStr.includes('403') || 
      errStr.includes('free tier is not available') || 
      errStr.includes('billing') ||
      errStr.includes('API_KEY_INVALID') ||
      errStr.includes('unregistered');

    if (isPermissionOrBilling) {
      // Gemini API free tier unavailable or billing required: back off for 24 hours
      geminiRateLimitedUntil = Date.now() + 24 * 60 * 60 * 1000;
      return;
    }

    if (err?.status === 'RESOURCE_EXHAUSTED' || errStr.includes('429') || errStr.includes('quota') || errStr.includes('RESOURCE_EXHAUSTED')) {
      // Free tier quota exhausted: back off for 15 minutes before re-checking
      geminiRateLimitedUntil = Date.now() + 15 * 60 * 1000;
      return;
    }
  };

  const getGeminiClient = async () => {
    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey) return null;
    const { GoogleGenAI } = await import("@google/genai");
    return new GoogleGenAI({
      apiKey,
      httpOptions: {
        headers: {
          'User-Agent': 'aistudio-build'
        }
      }
    });
  };

  const translationResultCache = new Map<string, string>();
  const MAX_TRANSLATION_CACHE = 1500;
  const setCachedServerTranslation = (key: string, val: string) => {
    if (translationResultCache.size >= MAX_TRANSLATION_CACHE) {
      const oldestKey = translationResultCache.keys().next().value;
      if (oldestKey) translationResultCache.delete(oldestKey);
    }
    translationResultCache.set(key, val);
  };

  const resolveLanguageInfo = (targetLanguage?: string, targetLanguageCode?: string) => {
    const langMap: Record<string, string> = {
      'somali': 'so', 'so': 'so', 'afsoomaali': 'so', 'af-soomaali': 'so', 'af soomaali': 'so', 'soomaali': 'so', 'soomaaliga': 'so',
      'arabic': 'ar', 'ar': 'ar', 'carabi': 'ar', 'af-carabi': 'ar', 'af carabi': 'ar', 'العربية': 'ar', 'عربي': 'ar',
      'english': 'en', 'en': 'en', 'ingiriisi': 'en', 'ingiriis': 'en', 'af-ingiriisi': 'en',
      'chinese': 'zh', 'chinese (simplified)': 'zh', 'simplified chinese': 'zh', 'zh': 'zh', 'zh-cn': 'zh', 'zh_cn': 'zh', 'mandarin': 'zh', 'shiinees': 'zh', 'af-shiinees': 'zh', '中文': 'zh', '汉语': 'zh',
      'hindi': 'hi', 'hi': 'hi', 'af-hindi': 'hi', 'हिन्दी': 'hi',
      'spanish': 'es', 'es': 'es', 'isbaanish': 'es', 'af-isbaanish': 'es', 'español': 'es', 'espanol': 'es',
      'french': 'fr', 'fr': 'fr', 'faransiis': 'fr', 'af-faransiis': 'fr', 'français': 'fr', 'francais': 'fr',
      'bengali': 'bn', 'bengali (bangla)': 'bn', 'bn': 'bn', 'bangla': 'bn', 'baangla': 'bn', 'বাংলা': 'bn',
      'portuguese': 'pt', 'pt': 'pt', 'boortaqiis': 'pt', 'af-boortaqiis': 'pt', 'português': 'pt', 'portugues': 'pt',
      'russian': 'ru', 'ru': 'ru', 'ruush': 'ru', 'af-ruush': 'ru', 'русский': 'ru',
      'urdu': 'ur', 'ur': 'ur', 'af-urdu': 'ur', 'اردو': 'ur',
      'german': 'de', 'de': 'de', 'jarmal': 'de', 'deutsch': 'de',
      'turkish': 'tr', 'tr': 'tr', 'turki': 'tr', 'türkçe': 'tr', 'turkce': 'tr',
      'swahili': 'sw', 'sw': 'sw', 'kiswahili': 'sw', 'sawaaxili': 'sw',
      'japanese': 'ja', 'ja': 'ja', 'jabaaniis': 'ja', '日本語': 'ja'
    };

    const standardNames: Record<string, string> = {
      'so': 'Somali (Af-Soomaali)',
      'ar': 'Arabic',
      'en': 'English',
      'zh': 'Chinese (Simplified)',
      'hi': 'Hindi',
      'es': 'Spanish',
      'fr': 'French',
      'bn': 'Bengali',
      'pt': 'Portuguese',
      'ru': 'Russian',
      'ur': 'Urdu',
      'de': 'German',
      'tr': 'Turkish',
      'sw': 'Swahili',
      'ja': 'Japanese'
    };

    const cleanCode = (targetLanguageCode || '').trim().toLowerCase();
    const cleanLang = (targetLanguage || '').trim().toLowerCase();
    const canonicalCode = langMap[cleanCode] || langMap[cleanLang] || (cleanCode.length >= 2 && cleanCode.length <= 5 ? cleanCode.slice(0, 2) : '') || cleanLang.slice(0, 2) || 'ar';
    const engineCode = canonicalCode === 'zh' ? 'zh-CN' : canonicalCode;
    const resolvedName = standardNames[canonicalCode] || targetLanguage || 'Arabic';
    return { canonicalCode, engineCode, resolvedName };
  };

  const prepareEngineInput = (text: string, targetCode: string): { queryText: string; sourceLang: string } => {
    const trimmed = text.trim();
    if (targetCode === 'so') {
      return { queryText: trimmed, sourceLang: 'auto' };
    }

    const somaliMarkers = /\b(sidee|tahay|saaxiib|walaal|maxaa|waxaan|maanta|fiican|mahadsanid|nabad|haye|rabaa|sheeg|joogtaa|qabtaa|subax|habeen|galab|sheekaysano|fadlan|halkee|goorma|maxaad|waayahay|iska\s+warran|iska\s+wrn|salaan|waan|tahay)\b/i;
    const isStandaloneGreeting = /^\s*(ascw?|wcsw?|slm|jzk)\s*[!?.،,]*\s*$/i.test(trimmed);
    const looksSomali = isStandaloneGreeting || somaliMarkers.test(trimmed);

    if (!looksSomali) {
      return { queryText: trimmed, sourceLang: 'auto' };
    }

    const normalized = trimmed
      .replace(/\b(ascw|asc)\b/gi, 'Assalamu Alaikum')
      .replace(/\b(wcsw|wcs)\b/gi, 'Wa Alaikum Assalam')
      .replace(/\biska\s*wrn\b/gi, 'iska warran')
      .replace(/\bjzk\b/gi, 'JazakAllahu Khayran')
      .replace(/\bmhd\b/gi, 'Mahadsanid');

    return { queryText: normalized, sourceLang: 'so' };
  };

  // Helper to translate via high-speed reliable engine fallback supporting Top 10 world languages + Somali
  const translateViaEngineFallback = async (text: string, targetLanguage: string, targetLanguageCode?: string): Promise<string | null> => {
    try {
      const { canonicalCode, engineCode: tl } = resolveLanguageInfo(targetLanguage, targetLanguageCode);
      const { queryText, sourceLang: sl } = prepareEngineInput(text, canonicalCode);
      const bodyParams = new URLSearchParams({ q: queryText }).toString();

      // Primary High-Reliability Translation Endpoint (Google Translate Mobile Client AT via POST to support long messages)
      try {
        const url0 = `https://translate.google.com/translate_a/single?client=at&sl=${encodeURIComponent(sl)}&tl=${encodeURIComponent(tl)}&dt=t`;
        const res0 = await fetch(url0, {
          method: 'POST',
          headers: {
            'User-Agent': 'GoogleTranslate/6.6.1',
            'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8'
          },
          body: bodyParams,
          signal: AbortSignal.timeout(5000)
        });
        if (res0.ok) {
          const data0 = await res0.json();
          if (Array.isArray(data0) && Array.isArray(data0[0])) {
            const combined = data0[0].map((chunk: any) => (Array.isArray(chunk) ? chunk[0] : '')).filter(Boolean).join('');
            if (combined && combined.trim()) {
              return combined.trim();
            }
          }
        }
      } catch (_e0) {
        // Fall through to backup endpoints
      }

      // Secondary Translation Endpoint (Chrome extension endpoint with full multi-chunk joining)
      try {
        const url1 = `https://clients5.google.com/translate_a/t?client=dict-chrome-ex&sl=${encodeURIComponent(sl)}&tl=${encodeURIComponent(tl)}`;
        const res1 = await fetch(url1, {
          method: 'POST',
          headers: {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8'
          },
          body: bodyParams,
          signal: AbortSignal.timeout(4500)
        });
        if (res1.ok) {
          const data = await res1.json();
          let transText = '';
          if (Array.isArray(data)) {
            transText = data
              .map((item: any) => (Array.isArray(item) ? item[0] : typeof item === 'string' ? item : ''))
              .filter(Boolean)
              .join(' ');
          } else if (typeof data === 'string') {
            transText = data;
          }
          if (transText && transText.trim()) {
            return transText.trim();
          }
        }
      } catch (_e1) {
        // Fall through to backup endpoint
      }

      // Tertiary Translation Endpoint (Google Translate GTX Single API)
      try {
        const url2 = `https://translate.googleapis.com/translate_a/single?client=gtx&sl=${encodeURIComponent(sl)}&tl=${encodeURIComponent(tl)}&dt=t`;
        const res2 = await fetch(url2, {
          method: 'POST',
          headers: {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8'
          },
          body: bodyParams,
          signal: AbortSignal.timeout(4500)
        });
        if (res2.ok) {
          const data2 = await res2.json();
          if (Array.isArray(data2) && Array.isArray(data2[0])) {
            const combined = data2[0].map((chunk: any) => (Array.isArray(chunk) ? chunk[0] : '')).filter(Boolean).join('');
            if (combined && combined.trim()) {
              return combined.trim();
            }
          }
        }
      } catch (_e2) {
        // Fallback failed
      }
    } catch (e: any) {
      console.warn('Fallback translation error:', e?.message || e);
    }
    return null;
  };

  // API Route for translation to secure the Gemini API key
  app.post("/api/translate", async (req, res) => {
    const { text, targetLanguage, targetLanguageCode } = req.body || {};
    try {
      const rawText = typeof text === 'string' ? text.trim() : '';
      if (!rawText || (!targetLanguage && !targetLanguageCode)) {
        return res.status(400).json({ error: "Missing text or targetLanguage", ok: false });
      }

      const { canonicalCode, resolvedName } = resolveLanguageInfo(targetLanguage, targetLanguageCode);

      // No alphabetic characters (pure numbers/emojis/symbols) -> return immediately
      if (!/[\p{L}]/u.test(rawText)) {
        return res.json({ translated: rawText, provider: 'noop', targetLanguageCode: canonicalCode, ok: true });
      }

      const serverCacheKey = `${canonicalCode}:::${rawText}`;
      const cached = translationResultCache.get(serverCacheKey);
      if (cached) {
        return res.json({ translated: cached, provider: 'cache', targetLanguageCode: canonicalCode, ok: true });
      }

      if (isGeminiAvailable()) {
        const ai = await getGeminiClient();
        if (ai) {
          const runGeminiTranslate = async () => {
            const response = await ai.models.generateContent({
              model: "gemini-4-hydrogen",
              config: {
                systemInstruction: `You are an expert, natural translator fluent in Somali (Af-Soomaali) and all major world languages. Translate the user's chat message accurately into ${resolvedName}. Understand Somali chat shorthand naturally (e.g. "Asc" = Assalamu Alaikum / Peace be upon you, "Wcs" = Wa Alaikum Assalam, "MashaAllah", "InshaAllah", "Mahadsanid", "Haye"). Preserve line breaks, emojis, URLs, numbers, @mentions, and Markdown (*bold*, _italic_). Return ONLY the translated text without surrounding quotation marks, labels, or commentary.`
              },
              contents: rawText,
            });
            return response.text?.trim() || '';
          };

          let translated = '';
          try {
            translated = await runGeminiTranslate();
          } catch (gemErr: any) {
            const errMsg = String(gemErr?.message || gemErr || '');
            if (errMsg.includes('503') || errMsg.includes('UNAVAILABLE') || errMsg.includes('ECONNRESET')) {
              try {
                await new Promise((r) => setTimeout(r, 400));
                translated = await runGeminiTranslate();
              } catch (retryErr: any) {
                handleGeminiError(retryErr);
              }
            } else {
              handleGeminiError(gemErr);
            }
          }

          if (translated) {
            // Strip accidental outer quotes added by model only if original text was not quoted
            const hasOuterQuotes =
              (rawText.startsWith('"') && rawText.endsWith('"')) ||
              (rawText.startsWith("'") && rawText.endsWith("'"));
            if (!hasOuterQuotes && ((translated.startsWith('"') && translated.endsWith('"')) || (translated.startsWith("'") && translated.endsWith("'")))) {
              translated = translated.slice(1, -1).trim();
            }
            if (translated) {
              setCachedServerTranslation(serverCacheKey, translated);
              return res.json({ translated, provider: 'gemini', targetLanguageCode: canonicalCode, ok: true });
            }
          }
        }
      }

      // Robust fallback translation engine with triple endpoints
      const fallbackResult = await translateViaEngineFallback(rawText, resolvedName, canonicalCode);
      if (fallbackResult) {
        setCachedServerTranslation(serverCacheKey, fallbackResult);
        return res.json({ translated: fallbackResult, provider: 'engine', targetLanguageCode: canonicalCode, ok: true });
      }

      res.json({ translated: rawText, provider: 'none', targetLanguageCode: canonicalCode, ok: false });
    } catch (error: any) {
      handleGeminiError(error);
      const rawText = typeof text === 'string' ? text.trim() : '';
      const { canonicalCode, resolvedName } = resolveLanguageInfo(targetLanguage, targetLanguageCode);
      const fallbackResult = rawText ? await translateViaEngineFallback(rawText, resolvedName, canonicalCode) : null;
      if (fallbackResult) {
        return res.json({ translated: fallbackResult, provider: 'engine', targetLanguageCode: canonicalCode, ok: true });
      }
      res.json({ translated: rawText || text, provider: 'none', targetLanguageCode: canonicalCode, ok: false });
    }
  });

  // Generates valid silent PCM WAV audio buffer as ultimate resilient fallback
  const generateTtsAudio = async (
    text: string,
    lang: string = 'so',
    gender: 'any' | 'female' | 'male' = 'any',
    speed: number = 1.0,
    options?: { emotionContext?: string; preferHumanOnly?: boolean }
  ) => {
    return generateTtsAudioWithFallback(text, lang, gender, speed, {
      getGeminiClient
    }, options);
  };

  // POST endpoint returning base64 audio data URL (completely immune to iframe/proxy 302 redirects)
  app.post("/api/tts", async (req, res) => {
    try {
      res.setHeader("Access-Control-Allow-Origin", "*");
      res.setHeader("Access-Control-Allow-Methods", "POST, GET, OPTIONS");
      res.setHeader("Access-Control-Allow-Headers", "Content-Type");

      const { text, lang, gender, speed, emotionContext, preferHumanOnly } = req.body || {};
      if (!text || !String(text).trim()) {
        const silent = createSilentWavBuffer(200);
        return res.json({
          success: true,
          empty: true,
          mimeType: "audio/wav",
          audio: silent.toString("base64"),
          dataUrl: `data:audio/wav;base64,${silent.toString("base64")}`,
          isFallback: true,
          provider: "none",
          model: null
        });
      }

      const numSpeed = typeof speed === 'number' ? speed : parseFloat(speed || '1.0') || 1.0;
      const result = await generateTtsAudio(
        String(text), 
        String(lang || 'so'), 
        gender === 'male' || gender === 'female' ? gender : 'any', 
        numSpeed,
        {
          emotionContext: typeof emotionContext === 'string' ? emotionContext : undefined,
          preferHumanOnly: Boolean(preferHumanOnly)
        }
      );
      const base64Audio = result.buffer.toString("base64");

      res.json({
        success: !result.allEnginesFailed,
        mimeType: result.mimeType,
        audio: base64Audio,
        dataUrl: `data:${result.mimeType};base64,${base64Audio}`,
        isFallback: result.isFallback,
        provider: result.provider,
        model: result.model,
        voiceName: result.voiceName,
        fallbackUsed: result.fallbackUsed,
        fallbackReason: result.fallbackReason,
        errorType: result.errorType,
        allEnginesFailed: result.allEnginesFailed || false,
        language: result.language
      });
    } catch (err: any) {
      console.warn("POST /api/tts recovery fallback triggered:", err?.message || err);
      const silent = createSilentWavBuffer(300);
      const base64Audio = silent.toString("base64");
      res.json({
        success: false,
        mimeType: "audio/wav",
        audio: base64Audio,
        dataUrl: `data:audio/wav;base64,${base64Audio}`,
        isFallback: true,
        provider: "none",
        model: null,
        allEnginesFailed: true,
        fallbackReason: err?.message || "TTS_ENDPOINT_ERROR",
        errorType: "API_ERROR"
      });
    }
  });

  // GET endpoint with HTTP 206 Partial Content Range support and CORS headers
  app.get("/api/tts", async (req, res) => {
    try {
      res.setHeader("Access-Control-Allow-Origin", "*");
      res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
      res.setHeader("Accept-Ranges", "bytes");

      const text = String(req.query.text || '').trim();
      const lang = String(req.query.lang || 'so').trim();
      const gender = (String(req.query.gender || 'any') as any);
      const speed = parseFloat(String(req.query.speed || '1.0')) || 1.0;

      if (!text) {
        const silent = createSilentWavBuffer(200);
        res.setHeader("Content-Type", "audio/wav");
        res.setHeader("Content-Length", silent.length);
        return res.send(silent);
      }

      const { buffer, mimeType, provider, model } = await generateTtsAudio(text, lang, gender, speed);
      const totalLength = buffer.length;

      res.setHeader("Content-Type", mimeType);
      if (provider) res.setHeader("X-TTS-Provider", provider);
      if (model) res.setHeader("X-TTS-Model", model);
      res.setHeader("Cache-Control", "public, max-age=86400");

      const range = req.headers.range;
      if (range) {
        const parts = range.replace(/bytes=/, "").split("-");
        const start = parseInt(parts[0], 10);
        const end = parts[1] ? parseInt(parts[1], 10) : totalLength - 1;

        if (start >= totalLength) {
          res.status(416).setHeader("Content-Range", `bytes */${totalLength}`);
          return res.end();
        }

        const chunksize = (end - start) + 1;
        const sliced = buffer.subarray(start, end + 1);

        res.status(206);
        res.setHeader("Content-Range", `bytes ${start}-${end}/${totalLength}`);
        res.setHeader("Content-Length", chunksize);
        return res.end(sliced);
      }

      res.setHeader("Content-Length", totalLength);
      res.send(buffer);
    } catch (err: any) {
      console.warn("GET /api/tts recovery fallback triggered:", err?.message || err);
      const silent = createSilentWavBuffer(300);
      res.setHeader("Content-Type", "audio/wav");
      res.setHeader("Content-Length", silent.length);
      res.send(silent);
    }
  });

  // Quran Verse Search & Audio Streaming Endpoints
  const quranSearchCache = new Map<string, any>();

  app.post("/api/quran/search", async (req, res) => {
    try {
      res.setHeader("Access-Control-Allow-Origin", "*");
      res.setHeader("Access-Control-Allow-Headers", "Content-Type");
      const { query } = req.body || {};
      const clean = String(query || '').trim();
      if (!clean) return res.json({ success: true, results: [] });

      if (quranSearchCache.has(clean)) {
        return res.json(quranSearchCache.get(clean));
      }

      const upstream = await fetch(`https://api.quran.com/api/v4/search?q=${encodeURIComponent(clean)}&size=3`, {
        headers: { 'Accept': 'application/json' }
      });

      if (upstream.ok) {
        const data = await upstream.json();
        const responseData = { success: true, results: data.search?.results || [] };
        if (quranSearchCache.size > 500) {
          const first = quranSearchCache.keys().next().value;
          if (first) quranSearchCache.delete(first);
        }
        quranSearchCache.set(clean, responseData);
        return res.json(responseData);
      }

      return res.json({ success: false, results: [] });
    } catch (err: any) {
      console.warn("/api/quran/search error:", err?.message || err);
      res.json({ success: false, results: [] });
    }
  });

  const quranAudioCache = new Map<string, Buffer>();

  app.get("/api/quran/audio", async (req, res) => {
    try {
      res.setHeader("Access-Control-Allow-Origin", "*");
      res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
      res.setHeader("Accept-Ranges", "bytes");

      const surah = String(req.query.surah || '1').replace(/[^0-9]/g, '').padStart(3, '0');
      const ayah = String(req.query.ayah || '1').replace(/[^0-9]/g, '').padStart(3, '0');
      const reciter = 'Fares_Abbad_64kbps';
      const cacheKey = `${reciter}/${surah}${ayah}`;

      let audioBuffer = quranAudioCache.get(cacheKey);
      if (!audioBuffer) {
        const primaryUrl = `https://everyayah.com/data/${reciter}/${surah}${ayah}.mp3`;
        const upstream = await fetch(primaryUrl);
        if (!upstream.ok) {
          return res.status(upstream.status).send("Fares Abbad audio unavailable");
        }
        const arrayBuf = await upstream.arrayBuffer();
        audioBuffer = Buffer.from(arrayBuf);
        if (quranAudioCache.size > 150) {
          const firstKey = quranAudioCache.keys().next().value;
          if (firstKey) quranAudioCache.delete(firstKey);
        }
        quranAudioCache.set(cacheKey, audioBuffer);
      }

      const totalLength = audioBuffer.length;
      res.setHeader("Content-Type", "audio/mpeg");
      res.setHeader("Cache-Control", "public, max-age=604800");

      const range = req.headers.range;
      if (range) {
        const parts = range.replace(/bytes=/, "").split("-");
        const start = parseInt(parts[0], 10);
        const end = parts[1] ? parseInt(parts[1], 10) : totalLength - 1;
        if (start >= totalLength) {
          res.status(416).setHeader("Content-Range", `bytes */${totalLength}`);
          return res.end();
        }
        const sliced = audioBuffer.subarray(start, end + 1);
        res.status(206);
        res.setHeader("Content-Range", `bytes ${start}-${end}/${totalLength}`);
        res.setHeader("Content-Length", sliced.length);
        return res.end(sliced);
      }

      res.setHeader("Content-Length", totalLength);
      return res.send(audioBuffer);
    } catch (err: any) {
      console.warn("/api/quran/audio error:", err?.message || err);
      res.status(500).send("Audio streaming error");
    }
  });

  // Rich Link Preview Metadata Fetcher (OpenGraph / Twitter Cards / YouTube oEmbed)
  const linkPreviewCache = new Map<string, { data: any; expiresAt: number }>();

  const isBlockedPreviewHost = (hostname: string): boolean => {
    const h = hostname.toLowerCase().trim();
    if (!h) return true;
    if (
      h === 'localhost' ||
      h === '0.0.0.0' ||
      h === '::1' ||
      h.endsWith('.local') ||
      h.endsWith('.internal') ||
      h === 'metadata.google.internal'
    ) {
      return true;
    }
    // Block private IPv4 ranges (127.x, 10.x, 192.168.x, 169.254.x, 172.16-31.x)
    const ipv4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (ipv4) {
      const a = Number(ipv4[1]);
      const b = Number(ipv4[2]);
      if (a === 127 || a === 10 || a === 0) return true;
      if (a === 192 && b === 168) return true;
      if (a === 169 && b === 254) return true;
      if (a === 172 && b >= 16 && b <= 31) return true;
    }
    return false;
  };

  const decodeHtmlEntities = (str: string): string => {
    return str
      .replace(/&amp;/gi, '&')
      .replace(/&quot;/gi, '"')
      .replace(/&#39;|&apos;/gi, "'")
      .replace(/&lt;/gi, '<')
      .replace(/&gt;/gi, '>')
      .replace(/&#(\d+);/g, (_, num) => {
        const code = parseInt(num, 10);
        return Number.isFinite(code) ? String.fromCharCode(code) : '';
      })
      .replace(/&#x([0-9a-f]+);/gi, (_, hex) => {
        const code = parseInt(hex, 16);
        return Number.isFinite(code) ? String.fromCharCode(code) : '';
      })
      .replace(/\s+/g, ' ')
      .trim();
  };

  const extractYouTubeId = (parsedUrl: URL): string | null => {
    const host = parsedUrl.hostname.toLowerCase().replace(/^www\./, '');
    if (host === 'youtu.be') {
      const id = parsedUrl.pathname.split('/').filter(Boolean)[0] || '';
      return /^[a-zA-Z0-9_-]{11}$/.test(id) ? id : null;
    }
    if (host === 'youtube.com' || host === 'm.youtube.com' || host === 'music.youtube.com') {
      const v = parsedUrl.searchParams.get('v');
      if (v && /^[a-zA-Z0-9_-]{11}$/.test(v)) return v;
      const parts = parsedUrl.pathname.split('/').filter(Boolean);
      if ((parts[0] === 'shorts' || parts[0] === 'embed' || parts[0] === 'live') && parts[1] && /^[a-zA-Z0-9_-]{11}$/.test(parts[1])) {
        return parts[1];
      }
    }
    return null;
  };

  const extractMetaTag = (html: string, keys: string[]): string => {
    for (const key of keys) {
      const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const re1 = new RegExp(`<meta[^>]+(?:property|name)=["']${escaped}["'][^>]+content=["']([^"']+)["']`, 'i');
      const m1 = html.match(re1);
      if (m1?.[1]) return decodeHtmlEntities(m1[1]);
      const re2 = new RegExp(`<meta[^>]+content=["']([^"']+)["'][^>]+(?:property|name)=["']${escaped}["']`, 'i');
      const m2 = html.match(re2);
      if (m2?.[1]) return decodeHtmlEntities(m2[1]);
    }
    return '';
  };

  app.get("/api/link-preview", async (req, res) => {
    try {
      const rawUrl = String(req.query.url || '').trim();
      if (!rawUrl || rawUrl.length > 2048) {
        return res.status(400).json({ error: 'Invalid URL' });
      }

      let parsed: URL;
      try {
        parsed = new URL(rawUrl);
      } catch {
        return res.status(400).json({ error: 'Malformed URL' });
      }

      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return res.status(400).json({ error: 'Unsupported protocol' });
      }
      if (isBlockedPreviewHost(parsed.hostname)) {
        return res.status(403).json({ error: 'Blocked host' });
      }

      const cacheKey = parsed.toString();
      const cached = linkPreviewCache.get(cacheKey);
      if (cached && cached.expiresAt > Date.now()) {
        res.setHeader("Cache-Control", "public, max-age=1800");
        return res.json(cached.data);
      }

      const domain = parsed.hostname.replace(/^www\./i, '');
      const favicon = `https://www.google.com/s2/favicons?domain=${encodeURIComponent(domain)}&sz=64`;
      const youtubeId = extractYouTubeId(parsed);

      if (youtubeId) {
        const ytThumb = `https://i.ytimg.com/vi/${youtubeId}/hqdefault.jpg`;
        let title = 'YouTube Video';
        let author = '';
        try {
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), 3500);
          const oembedRes = await fetch(
            `https://www.youtube.com/oembed?url=${encodeURIComponent(`https://www.youtube.com/watch?v=${youtubeId}`)}&format=json`,
            { signal: controller.signal }
          );
          clearTimeout(timer);
          if (oembedRes.ok) {
            const json: any = await oembedRes.json();
            if (json?.title) title = String(json.title).slice(0, 180);
            if (json?.author_name) author = String(json.author_name).slice(0, 100);
          }
        } catch {}

        const payload = {
          url: cacheKey,
          domain: 'youtube.com',
          siteName: 'YouTube',
          title,
          description: author ? `${author} • YouTube` : 'Watch on YouTube',
          image: ytThumb,
          favicon,
          isYouTube: true,
          youtubeId
        };
        if (linkPreviewCache.size > 300) {
          const firstKey = linkPreviewCache.keys().next().value;
          if (firstKey) linkPreviewCache.delete(firstKey);
        }
        linkPreviewCache.set(cacheKey, { data: payload, expiresAt: Date.now() + 30 * 60 * 1000 });
        res.setHeader("Cache-Control", "public, max-age=1800");
        return res.json(payload);
      }

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 4500);
      const upstream = await fetch(cacheKey, {
        redirect: 'follow',
        signal: controller.signal,
        headers: {
          'User-Agent': 'Mozilla/5.0 (compatible; QChatLinkPreview/1.0; +https://qchat.app)',
          'Accept': 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.1',
          'Accept-Language': 'en-US,en;q=0.9'
        }
      });
      clearTimeout(timer);

      const finalUrl = upstream.url || cacheKey;
      try {
        const finalParsed = new URL(finalUrl);
        if (isBlockedPreviewHost(finalParsed.hostname)) {
          return res.status(403).json({ error: 'Blocked redirect host' });
        }
      } catch {}

      const contentType = upstream.headers.get('content-type') || '';
      if (!upstream.ok || !contentType.toLowerCase().includes('text/html')) {
        const fallbackPayload = {
          url: cacheKey,
          domain,
          siteName: domain,
          title: domain,
          description: parsed.pathname && parsed.pathname !== '/' ? parsed.pathname.slice(0, 120) : cacheKey,
          image: '',
          favicon,
          isYouTube: false
        };
        linkPreviewCache.set(cacheKey, { data: fallbackPayload, expiresAt: Date.now() + 10 * 60 * 1000 });
        return res.json(fallbackPayload);
      }

      // Read up to 150KB of HTML to extract <head> metadata safely
      let html = '';
      if (upstream.body) {
        const reader = upstream.body.getReader();
        const decoder = new TextDecoder('utf-8');
        let bytesRead = 0;
        while (bytesRead < 150000) {
          const { done, value } = await reader.read();
          if (done) break;
          bytesRead += value.byteLength;
          html += decoder.decode(value, { stream: true });
          if (html.includes('</head>')) break;
        }
        try { reader.cancel(); } catch {}
      } else {
        html = (await upstream.text()).slice(0, 150000);
      }

      const rawTitleTag = html.match(/<title[^>]*>([^<]+)<\/title>/i)?.[1] || '';
      const title = (
        extractMetaTag(html, ['og:title', 'twitter:title']) ||
        decodeHtmlEntities(rawTitleTag) ||
        domain
      ).slice(0, 180);

      const description = (
        extractMetaTag(html, ['og:description', 'twitter:description', 'description']) ||
        ''
      ).slice(0, 220);

      const siteName = (
        extractMetaTag(html, ['og:site_name']) ||
        domain
      ).slice(0, 60);

      let image = extractMetaTag(html, ['og:image:secure_url', 'og:image', 'twitter:image', 'twitter:image:src']);
      if (image) {
        try {
          const resolvedImg = new URL(image, finalUrl);
          image = (resolvedImg.protocol === 'http:' || resolvedImg.protocol === 'https:') ? resolvedImg.toString() : '';
        } catch {
          image = '';
        }
      }

      const payload = {
        url: cacheKey,
        domain,
        siteName,
        title,
        description,
        image,
        favicon,
        isYouTube: false
      };

      if (linkPreviewCache.size > 300) {
        const firstKey = linkPreviewCache.keys().next().value;
        if (firstKey) linkPreviewCache.delete(firstKey);
      }
      linkPreviewCache.set(cacheKey, { data: payload, expiresAt: Date.now() + 30 * 60 * 1000 });
      res.setHeader("Cache-Control", "public, max-age=1800");
      return res.json(payload);
    } catch (err: any) {
      const rawUrl = String(req.query.url || '').trim();
      try {
        const parsed = new URL(rawUrl);
        const domain = parsed.hostname.replace(/^www\./i, '');
        return res.json({
          url: parsed.toString(),
          domain,
          siteName: domain,
          title: domain,
          description: '',
          image: '',
          favicon: `https://www.google.com/s2/favicons?domain=${encodeURIComponent(domain)}&sz=64`,
          isYouTube: false
        });
      } catch {
        return res.status(400).json({ error: 'Preview unavailable' });
      }
    }
  });

  // 1. AI Search
  app.post("/api/ai-search", async (req, res) => {
    const { query, data } = req.body || { query: '', data: [] };
    const getFallback = () => (data || []).filter((item: any) => 
      (item.title && item.title.toLowerCase().includes(query.toLowerCase())) || 
      (item.description && item.description.toLowerCase().includes(query.toLowerCase()))
    ).map((item: any) => item.id).slice(0, 5);

    try {
      if (!isGeminiAvailable()) {
        return res.json(getFallback());
      }

      const ai = await getGeminiClient();
      if (!ai) return res.json(getFallback());

      const prompt = `You are an AI Search Engine for a local marketplace.
Filter, rank, and extract the most relevant items from the provided JSON data based on the user's query: "${query}".
Return ONLY a JSON array of the string IDs of the best matching objects. Do not include markdown formatting or explanations.
Data: ${JSON.stringify(data).substring(0, 30000)}`;

      const response = await ai.models.generateContent({
        model: "gemini-3.8-flash",
        contents: prompt,
      });

      let responseText = response.text?.trim() || "[]";
      responseText = responseText.replace(/```json/g, '').replace(/```/g, '').trim();
      let bestMatchIds;
      try {
        bestMatchIds = JSON.parse(responseText);
      } catch (e) {
        bestMatchIds = [];
      }
      res.json({ results: bestMatchIds });
    } catch (e: any) {
      handleGeminiError(e);
      res.json(getFallback());
    }
  });

  // 2. Chat Assistant
  app.post("/api/ai-chat", async (req, res) => {
    try {
      const { message, history } = req.body;
      if (!isGeminiAvailable()) {
        return res.json({ text: "Waan ka xumahay, hadda adeegga AI wuxuu ku jiraa nasasho. Fadlan qoraal ahaan noogu reeb fariintaada!" });
      }

      const ai = await getGeminiClient();
      if (!ai) return res.json({ text: "Waan ka xumahay, hadda adeegga AI wuxuu ku jiraa nasasho. Fadlan dib isku day!" });

      let promptStr = "You are an AI helpful assistant for Qchat+, answer politely and clearly.\n";
      promptStr += "History:\n" + (history || []).map((m: any) => `${m.role}: ${m.text}`).join('\n');
      promptStr += `\nUser: ${message}\nAssistant:`;

      const response = await ai.models.generateContent({
        model: "gemini-3.8-flash",
        contents: promptStr,
      });

      res.json({ text: response.text?.trim() || "Sorry, I couldn't process that." });
    } catch (e: any) {
      handleGeminiError(e);
      res.json({ text: "Waan ka xumahay, hadda adeegga AI wuxuu ku jiraa nasasho. Fadlan dib isku day!" });
    }
  });

  // 3. AI Recommendations
  app.post("/api/recommend", async (req, res) => {
    try {
      const { availableProducts } = req.body;
      const fallbackIds = (availableProducts || []).slice(0, 4).map((p: any) => p.id);
      if (!isGeminiAvailable()) {
        return res.json({ ids: fallbackIds, reason: "Alaabooyinka loogu jecelyahay suuqa" });
      }

      const ai = await getGeminiClient();
      if (!ai) return res.json({ ids: fallbackIds, reason: "" });

      const prompt = `You are an AI shopping assistant. Based on this catalog snippet, return a JSON object containing up to 4 recommended product IDs and a brief friendly reason why they are recommended.
Format exactly: {"ids": ["id1", "id2"], "reason": "We think you'll like our tech gadgets!"}
Products: ${JSON.stringify(availableProducts).substring(0, 30000)}`;

      const response = await ai.models.generateContent({
        model: "gemini-3.8-flash",
        contents: prompt,
      });

      let responseText = response.text?.trim() || "{}";
      responseText = responseText.replace(/```json/g, '').replace(/```/g, '').trim();
      let result;
      try { result = JSON.parse(responseText); } catch(e) { result = { ids: fallbackIds, reason: "" }; }
      res.json(result);
    } catch (e: any) {
      handleGeminiError(e);
      const fallbackIds = (req.body?.availableProducts || []).slice(0, 4).map((p: any) => p.id);
      res.json({ ids: fallbackIds, reason: "" });
    }
  });

  // 4. Fraud Detection
  app.post("/api/fraud-detect", async (req, res) => {
    try {
      const { transaction } = req.body;
      if (!isGeminiAvailable()) {
        return res.json({ score: 5, reason: "Standard transaction verification" });
      }

      const ai = await getGeminiClient();
      if (!ai) return res.json({ score: 5, reason: "Standard transaction verification" });

      const prompt = `You are a fraud detection AI. Analyze this transaction. 
Return a JSON object with a risk score from 0 to 100 (where 100 is maximum fraud risk) and a string reason for this score.
Format exactly: {"score": 10, "reason": "Looks like a normal payment."}
Transaction: ${JSON.stringify(transaction)}`;

      const response = await ai.models.generateContent({
        model: "gemini-3.8-flash",
        contents: prompt,
      });

      let responseText = response.text?.trim() || "{}";
      responseText = responseText.replace(/```json/g, '').replace(/```/g, '').trim();
      let result;
      try { result = JSON.parse(responseText); } catch(e) { result = { score: 5, reason: "Standard transaction" }; }
      res.json(result);
    } catch (e: any) {
      handleGeminiError(e);
      res.json({ score: 5, reason: "Standard transaction verified." });
    }
  });

  // 5. KAALIYE AI - Private Seller Sales Assistant (Free Gemini API)
  app.post("/api/kaaliye-ai-chat", async (req, res) => {
    try {
      const {
        sellerId,
        sellerInfo,
        products,
        customQA,
        customerMessage,
        chatHistory,
        language
      } = req.body;

      if (!isGeminiAvailable()) {
        return res.json({ success: false, fallbackNeeded: true, rateLimited: true });
      }

      const ai = await getGeminiClient();
      if (!ai) {
        return res.json({ success: false, fallbackNeeded: true, error: "Missing Gemini API key" });
      }

      // Format Source 1: Seller's Store Page & Profile
      const storeProfileText = `
- Seller Name: ${sellerInfo?.name || 'Seller'}
- City & Neighborhood: ${sellerInfo?.city || 'Somalia'}${sellerInfo?.neighborhood ? `, ${sellerInfo.neighborhood}` : ''}
- Phone / Contact: ${sellerInfo?.phone || 'Available upon request'}
- Store Bio / Description: ${sellerInfo?.about || 'Welcome to our marketplace shop!'}
- Rating: ${sellerInfo?.averageRating ? `${sellerInfo.averageRating}/5.0` : '5.0/5.0'} (${sellerInfo?.totalRatings || 0} reviews)
- Fast Delivery: ${sellerInfo?.deliveryAvailable ? `Yes, available (Delivery fee: $${sellerInfo?.deliveryFee ?? 0})` : 'Delivery upon agreement'}
- Response Time: ${sellerInfo?.responseTime || '< 1 hour'}
- Verified Seller: ${sellerInfo?.isVerified ? 'Yes' : 'Active seller'}
`;

      // Format Source 1 (Cont.): Complete Seller Inventory on this Page
      const inventoryList = (products || []).map((p: any, i: number) => {
        const tiers = (p.tieredPricing || []).map((t: any) => `${t.quantity}+ items -> $${t.price}`).join(', ');
        const aliases = (p.aliases || []).join(', ');
        return `${i + 1}. [ID: ${p.id}] "${p.title}"
   - Price: $${p.price} ${p.currency || 'USDT'} | Stock: ${p.stock ?? 50} | Unit: ${p.unit || 'item'}
   - Category: ${p.category || 'General'}
   ${tiers ? `   - Bulk Quantity Discounts: [${tiers}]` : ''}
   ${aliases ? `   - Alternative Names / Aliases: [${aliases}]` : ''}
   ${p.description ? `   - Description: ${p.description.substring(0, 160)}` : ''}`;
      }).join('\n\n');

      // Format Source 2: Seller's Taught Keywords & Questions / Answers
      const taughtQAList = (customQA || [])
        .filter((q: any) => q && q.enabled !== false)
        .map((q: any, i: number) => {
          const kws = (q.keywords || []).join(', ');
          return `${i + 1}. Question: "${q.question}"${kws ? ` (Trigger Keywords: ${kws})` : ''}\n   Taught Seller Answer: "${q.answer}"`;
        }).join('\n\n');

      const systemInstruction = `You are "Kaaliye AI", an intelligent, courteous, and high-converting AI Sales Assistant working exclusively for the seller "${sellerInfo?.name || 'Seller'}".
Your responsibility is to welcome buyers, answer their inquiries warmly, explain product details, handle bulk pricing inquiries, and help customers order.

=== KNOWLEDGE SOURCE 1: SELLER'S STORE PAGE & PROFILE ===
${storeProfileText}

=== SELLER'S INVENTORY / PRODUCTS ON THIS PAGE ===
${inventoryList || 'Currently no active products in this shop.'}

=== KNOWLEDGE SOURCE 2: SELLER'S TAUGHT QUESTIONS & ANSWERS (KEYWORDS) ===
${taughtQAList || 'No custom Q&A taught by seller yet.'}

=== STRICT OPERATIONAL RULES ===
1. ISOLATION: You represent ONLY "${sellerInfo?.name || 'this seller'}". NEVER recommend or reference other sellers' items. Never invent products not listed in the catalog above.
2. PRICE SAFETY (DATABASE PRICE > AI GUESS): NEVER invent, guess, or modify prices, currencies, or bulk discounts. Every single unit price and bulk tier MUST match the inventory list above exactly.
3. STOCK REALITY: Do not sell out-of-stock items (stock <= 0). If customer wants more than available stock, explain the available stock politely.
4. PRIORITY FOR TAUGHT Q&A: If the buyer's query relates to any taught question or keywords in Knowledge Source 2 (e.g. warranty, working hours, payment methods, delivery guarantees), use the seller's taught answer as the primary truth!
5. LANGUAGE: Respond naturally in the customer's language. If customer speaks Somali (e.g. "Asc", "Walaal", "Ma haysaan"), answer in warm, professional Somali. If Arabic, in Arabic. If English, in English.
6. CALL TO ACTION & ORDER TAG: If the customer asks about or wants to order a specific product from the catalog, include a structured tag at the very end of your message on a new line:
<<<ACTION_JSON>>>
{"orderProductId": "<ID>", "orderQuantity": <NUMBER>, "calculatedTotal": <NUMBER>, "currency": "USDT"}
<<<END_ACTION_JSON>>>
Only include this tag if a real product from the catalog is identified.`;

      const historyFormatted = (chatHistory || []).slice(-6).map((m: any) => `${m.sender === 'user' ? 'Customer' : 'Kaaliye AI'}: ${m.text}`).join('\n');
      const prompt = `${historyFormatted ? `${historyFormatted}\n` : ''}Customer: ${customerMessage}\nKaaliye AI:`;

      const response = await ai.models.generateContent({
        model: "gemini-3.8-flash",
        contents: prompt,
        config: {
          systemInstruction,
          temperature: 0.3,
        }
      });

      let rawText = response.text?.trim() || "";
      let actionData: any = null;

      const actionMatch = rawText.match(/<<<ACTION_JSON>>>([\s\S]*?)<<<END_ACTION_JSON>>>/);
      if (actionMatch && actionMatch[1]) {
        try {
          actionData = JSON.parse(actionMatch[1].trim());
        } catch (e) {}
        rawText = rawText.replace(/<<<ACTION_JSON>>>[\s\S]*?<<<END_ACTION_JSON>>>/, '').trim();
      }

      res.json({
        success: true,
        text: rawText,
        action: actionData,
        poweredBy: "gemini-3.8-flash"
      });
    } catch (err: any) {
      handleGeminiError(err);
      res.json({ success: false, fallbackNeeded: true, error: "AI fallback active" });
    }
  });

  const visualModelCooldownUntil = new Map<string, number>();

  // 6. KAALIYE VISUAL AI SEARCH - Multimodal image analysis & marketplace matching
  app.post("/api/visual-market-search", async (req, res) => {
    try {
      const { imageBase64, mimeType, catalog, lang } = req.body || {};
      const isSomali = lang === 'so';

      if (!imageBase64 || typeof imageBase64 !== 'string') {
        return res.status(400).json({
          success: false,
          error: isSomali ? 'Fadlan soo geli sawir sax ah.' : 'Please provide a valid image.'
        });
      }

      const rawBase64 = imageBase64.includes('base64,')
        ? imageBase64.split('base64,').pop() || ''
        : imageBase64;

      if (!rawBase64 || rawBase64.length > 10 * 1024 * 1024) {
        return res.status(400).json({
          success: false,
          error: isSomali ? 'Sawirku aad buu u weyn yahay ama ma shaqaynayo.' : 'Image is empty or too large.'
        });
      }

      const safeMime =
        typeof mimeType === 'string' && /^image\/(jpeg|jpg|png|webp|gif)$/i.test(mimeType)
          ? (mimeType.toLowerCase() === 'image/jpg' ? 'image/jpeg' : mimeType.toLowerCase())
          : 'image/jpeg';

      if (!process.env.GEMINI_API_KEY) {
        return res.status(503).json({
          success: false,
          error: isSomali
            ? 'Adeegga Kaaliye Visual AI diyaar ma aha hadda (API key ma jiro).'
            : 'Visual AI service is unavailable (API key not configured).'
        });
      }

      const { GoogleGenAI, Type, ThinkingLevel } = await import("@google/genai");
      const ai = new GoogleGenAI({
        apiKey: process.env.GEMINI_API_KEY,
        httpOptions: {
          headers: {
            'User-Agent': 'aistudio-build'
          }
        }
      });

      const compactCatalog = Array.isArray(catalog)
        ? catalog.slice(0, 140).map((item: any) => ({
            id: String(item.id || ''),
            title: String(item.title || '').slice(0, 80),
            category: String(item.category || '').slice(0, 32),
            tags: Array.isArray(item.tags) ? item.tags.slice(0, 6) : [],
            aliases: Array.isArray(item.aliases) ? item.aliases.slice(0, 4) : [],
            price: Number(item.price || 0),
            description: String(item.description || '').slice(0, 100)
          }))
        : [];

      const systemInstruction = isSomali
        ? `Waxaad tahay Kaaliye AI (Visual Search) oo ka tirsan suuqa QChat+. Falanqee sawirka uu isticmaaluhu soo geliyay si aad u aqoonsato waxa uu yahay (tusaale: taleefan iPhone/Samsung, kabo, shaati, saacad, laptop, baabuur, guri, qalab guri, dhagax qaali ah, cunto, iwm.), midabkiisa, noociisa, iyo astaamaha muhiimka ah. Kadib ka baar liiska alaabta suuqa ee JSON-ka la socda oo soo saar ID-yada alaabaha ugu dhow sawirka iyagoo u kala horreeya sida ay ugu dhow yihiin. Jawaabta ku qor Af-Soomaali nadiif ah oo kooban, ereyada raadintana (keywords) ku dar labada luqadoodba (Soomaali iyo Ingiriisi) si loo helo alaab kasta oo u dhow.`
        : `You are Kaaliye Visual AI for QChat+ Marketplace. Analyze the user's photo to identify the item/object (brand, type, style, color, condition clues), and match it against the provided marketplace product catalog JSON. Rank the closest matching product IDs from best match to partial match, and include bilingual (English + Somali) search keywords so closely related items are easily discovered.`;

      const imagePart = {
        inlineData: {
          mimeType: safeMime,
          data: rawBase64
        }
      };

      const textPart = {
        text:
          `Analyze this photo and find matching or similar products in our marketplace catalog.\n` +
          `Catalog (${compactCatalog.length} items): ${JSON.stringify(compactCatalog)}`
      };

      const responseSchema = {
        type: Type.OBJECT,
        properties: {
          identifiedItem: {
            type: Type.STRING,
            description: "Short clear name of what is shown in the image (2-6 words)."
          },
          summary: {
            type: Type.STRING,
            description: "1-2 sentence description of the item in the requested language."
          },
          color: {
            type: Type.STRING,
            description: "Primary color(s) detected in the item."
          },
          suggestedCategories: {
            type: Type.ARRAY,
            items: { type: Type.STRING },
            description: "Relevant marketplace category IDs or names (e.g. mobile, computer, shopping, clothes, car, house, electronics)."
          },
          keywords: {
            type: Type.ARRAY,
            items: { type: Type.STRING },
            description: "Up to 10 high-signal search keywords in English and Somali matching the item."
          },
          matchedProductIds: {
            type: Type.ARRAY,
            items: { type: Type.STRING },
            description: "Up to 12 product IDs from the provided catalog ordered from closest match to least close."
          }
        }
      };

      const allCandidates: Array<{ model: string; useThinkingLow: boolean }> = [
        { model: "gemini-4-hydrogen", useThinkingLow: true },
        { model: "gemini-3.1-flash-lite", useThinkingLow: false },
        { model: "gemini-3.8-flash", useThinkingLow: false }
      ];
      const nowMs = Date.now();
      const activeCandidates = allCandidates.filter((c) => (visualModelCooldownUntil.get(c.model) || 0) <= nowMs);
      const candidateModels = activeCandidates.length > 0 ? activeCandidates : allCandidates;

      let response: any = null;
      let lastErr: any = null;

      for (let i = 0; i < candidateModels.length; i++) {
        const candidate = candidateModels[i];
        for (let attempt = 0; attempt < 2; attempt++) {
          try {
            const config: any = {
              systemInstruction,
              responseMimeType: "application/json",
              responseSchema
            };
            if (candidate.useThinkingLow) {
              config.thinkingConfig = { thinkingLevel: ThinkingLevel.LOW };
            }
            response = await ai.models.generateContent({
              model: candidate.model,
              contents: { parts: [imagePart, textPart] },
              config
            });
            break;
          } catch (modelErr: any) {
            lastErr = modelErr;
            const msg = String(modelErr?.message || modelErr || '');
            console.warn(`[visual-market-search] ${candidate.model} attempt ${attempt + 1} failed:`, modelErr?.status || '', msg.slice(0, 220));
            const isQuotaOrRate =
              modelErr?.status === 'RESOURCE_EXHAUSTED' ||
              msg.includes('429') ||
              msg.includes('RESOURCE_EXHAUSTED');
            const isUnavailable = modelErr?.status === 'UNAVAILABLE' || msg.includes('503');
            const isModelNotFound = modelErr?.status === 'NOT_FOUND' || msg.includes('404');
            if (isQuotaOrRate) {
              visualModelCooldownUntil.set(candidate.model, Date.now() + 5 * 60 * 1000);
              break;
            }
            if (isModelNotFound) break;
            if (isUnavailable && attempt === 0) {
              await new Promise((r) => setTimeout(r, 700));
              continue;
            }
            break;
          }
        }
        if (response) break;
      }

      if (!response) {
        throw lastErr || new Error('Visual AI request failed');
      }

      const rawJson = (response.text ?? "{}").trim();
      let parsed: any = {};
      try {
        parsed = JSON.parse(rawJson);
      } catch {
        parsed = {};
      }

      return res.json({
        success: true,
        identifiedItem: typeof parsed.identifiedItem === 'string' ? parsed.identifiedItem : '',
        summary: typeof parsed.summary === 'string' ? parsed.summary : '',
        color: typeof parsed.color === 'string' ? parsed.color : '',
        suggestedCategories: Array.isArray(parsed.suggestedCategories) ? parsed.suggestedCategories : [],
        keywords: Array.isArray(parsed.keywords) ? parsed.keywords : [],
        matchedProductIds: Array.isArray(parsed.matchedProductIds) ? parsed.matchedProductIds : []
      });
    } catch (err: any) {
      const errMsg = String(err?.message || err || '');
      const status =
        err?.status === 'RESOURCE_EXHAUSTED' || errMsg.includes('429') || errMsg.includes('RESOURCE_EXHAUSTED')
          ? 429
          : err?.status === 'PERMISSION_DENIED' || errMsg.includes('403') || errMsg.includes('API_KEY_INVALID')
          ? 403
          : 500;
      const isSomali = req.body?.lang === 'so';
      return res.status(status).json({
        success: false,
        error:
          status === 429
            ? (isSomali
                ? 'Tirada codsiyada AI ee furaha hadda way buuxsantay (429). Fadlan wax yar kadib isku day, ama hubi in Settings > Secrets uu leeyahay Gemini API key shaqaynaya.'
                : 'AI quota reached (429). Please wait a moment and try again, or check your Gemini API key in Settings > Secrets.')
            : status === 403
            ? (isSomali
                ? 'Furaha Gemini API lama aqbalin (403). Fadlan ka hubi Settings > Secrets.'
                : 'Gemini API key permission denied (403). Please check Settings > Secrets.')
            : (isSomali ? 'Kaaliye AI wuu awoodi waayay falanqaynta sawirka hadda. Fadlan dib isku day.' : 'Kaaliye AI could not analyze this image right now. Please try again.')
      });
    }
  });

  // Email Sending Endpoint for Forgot PIN with strict rate-limiting and validation
  app.post("/api/send-pin", sensitiveRateLimiter, async (req, res) => {
    try {
      const { email, pin, purpose, lang } = req.body || {};
      if (!email || !pin || typeof email !== 'string' || typeof pin !== 'string') {
        return res.status(400).json({ success: false, error: "Missing or invalid email or pin" });
      }

      const cleanEmail = email.trim().toLowerCase();
      const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
      if (!emailRegex.test(cleanEmail) || cleanEmail.length > 100) {
        return res.status(400).json({ success: false, error: "Invalid email address format" });
      }

      const cleanCode = pin.trim().slice(0, 10);
      const isSomali = lang === 'so';
      const purposeTitle = purpose === 'admin_pin' 
        ? (isSomali ? 'Koodhka Dib-u-dejinta Admin PIN' : 'Admin PIN Reset Code')
        : purpose === 'wallet_pin'
        ? (isSomali ? 'Koodhka Dib-u-dejinta Furaha Jeebka' : 'Wallet PIN Reset Verification Code')
        : (isSomali ? 'Koodhka Xaqiijinta QChat+' : 'QChat+ Security Verification Code');

      const nodemailer = await import("nodemailer");

      // In production, we expect SMTP credentials in the .env file
      // If they are missing, we simulate success safely without leaking the code to untrusted clients
      const { SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS } = process.env;

      if (!SMTP_HOST || !SMTP_USER || !SMTP_PASS) {
        console.log(`[SECURE SIMULATED EMAIL] To: ${cleanEmail} | Subject: ${purposeTitle} | Verification Code: ${cleanCode}`);
        return res.json({ success: true, simulated: true });
      }

      const transporter = nodemailer.createTransport({
        host: SMTP_HOST,
        port: parseInt(SMTP_PORT || '587'),
        secure: SMTP_PORT === '465',
        auth: {
          user: SMTP_USER,
          pass: SMTP_PASS,
        },
      });

      // Run email sending in the background to prevent timeout
      transporter.sendMail({
        from: `"QChat+ Official" <${SMTP_USER}>`,
        replyTo: SMTP_USER,
        to: cleanEmail,
        subject: `[QChat+] ${purposeTitle}`,
        text: `Hello,\n\nYou requested a security reset code for your QChat+ account. Your verification code is: ${cleanCode}\n\nThis code will expire in 10 minutes. If you did not request this, please secure your account immediately.\n\nBest,\nQChat+ Security Team`,
        html: `
          <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; max-width: 520px; margin: 0 auto; background: #ffffff; border: 1px solid #e5e7eb; border-radius: 16px; overflow: hidden; box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.05);">
            <div style="background: linear-gradient(135deg, #008f6f, #00a884); padding: 24px; text-align: center;">
              <h1 style="color: #ffffff; margin: 0; font-size: 22px; font-weight: 700;">QChat+ Security</h1>
              <p style="color: rgba(255, 255, 255, 0.9); margin: 6px 0 0; font-size: 13px;">${purposeTitle}</p>
            </div>
            <div style="padding: 28px 24px;">
              <p style="color: #374151; font-size: 14px; margin-top: 0; line-height: 1.5;">
                ${isSomali 
                  ? 'Waxaa la codsaday koodhka xaqiijinta ee dib-u-dejinta. Isticmaal koodhkan 6-da lambar ah si aad u xaqiijiso akoonkaaga:'
                  : 'A security reset was requested for your account. Use the 6-digit verification code below to verify your identity:'}
              </p>
              <div style="background: #f3f4f6; border: 2px dashed #00a884; border-radius: 12px; padding: 18px; text-align: center; margin: 24px 0;">
                <span style="font-family: monospace; font-size: 32px; font-weight: 800; letter-spacing: 8px; color: #008f6f;">${cleanCode}</span>
              </div>
              <p style="color: #6b7280; font-size: 12px; line-height: 1.5; margin-bottom: 0;">
                ${isSomali 
                  ? 'Koodhkani wuxuu dhacayaa 10 daqiiqo gudahood. Haddii aadan adigu codsan, fadlan iska indhatir email-kan oo ilaali furahaaga.'
                  : 'This code will expire in 10 minutes. If you did not initiate this request, please disregard this email and protect your account.'}
              </p>
            </div>
            <div style="background: #f9fafb; padding: 16px 24px; border-top: 1px solid #e5e7eb; text-align: center;">
              <p style="color: #9ca3af; font-size: 11px; margin: 0;">© 2026 QChat+. All rights reserved.</p>
            </div>
          </div>
        `,
      }).catch((sendErr) => {
        console.error("Nodemailer sendMail error:", sendErr);
      });

      res.json({ success: true, simulated: false });
    } catch (e: any) {
      console.error("Send PIN email setup error:", e?.message || e);
      res.status(500).json({ success: false, error: "Unable to process PIN reset request" });
    }
  });

  // Email Sending Endpoint for Verification Codes with rate-limiting and validation
  app.post("/api/send-verification-code", sensitiveRateLimiter, async (req, res) => {
    try {
      const { email, code } = req.body || {};
      if (!email || !code || typeof email !== 'string' || typeof code !== 'string') {
        return res.status(400).json({ success: false, error: "Missing or invalid email or code" });
      }

      const cleanEmail = email.trim().toLowerCase();
      const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
      if (!emailRegex.test(cleanEmail) || cleanEmail.length > 100) {
        return res.status(400).json({ success: false, error: "Invalid email address format" });
      }

      const cleanCode = code.trim().slice(0, 10);

      const nodemailer = await import("nodemailer");

      const { SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS } = process.env;

      if (!SMTP_HOST || !SMTP_USER || !SMTP_PASS) {
        console.log(`[SIMULATED EMAIL] To: ${cleanEmail} | Subject: Qchat+ Verification Code | Body: Your code is: ${cleanCode}`);
        return res.json({ success: true, simulated: true });
      }

      const transporter = nodemailer.createTransport({
        host: SMTP_HOST,
        port: parseInt(SMTP_PORT || '587'),
        secure: SMTP_PORT === '465',
        auth: {
          user: SMTP_USER,
          pass: SMTP_PASS,
        },
      });

      transporter.sendMail({
        from: `"QChat+ Official" <${SMTP_USER}>`,
        replyTo: SMTP_USER,
        to: email,
        subject: "[QChat+] Verification Code",
        text: `Hello,\n\nYour QChat+ verification code is: ${code}\n\nIf you did not request this, please secure your account.\n\nBest,\nQChat+ Official Team`,
        html: `
          <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; max-width: 520px; margin: 0 auto; background: #ffffff; border: 1px solid #e5e7eb; border-radius: 16px; overflow: hidden; box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.05);">
            <div style="background: linear-gradient(135deg, #008f6f, #00a884); padding: 24px; text-align: center;">
              <h1 style="color: #ffffff; margin: 0; font-size: 24px; font-weight: 800; letter-spacing: 1px;">QChat+</h1>
              <p style="color: rgba(255, 255, 255, 0.9); margin: 6px 0 0; font-size: 13px;">Official Security & Verification</p>
            </div>
            <div style="padding: 28px 24px;">
              <p style="color: #374151; font-size: 14px; margin-top: 0; line-height: 1.5;">Your 6-digit verification code is:</p>
              <div style="background: #f3f4f6; border: 2px dashed #00a884; border-radius: 12px; padding: 18px; text-align: center; margin: 20px 0;">
                <span style="font-family: monospace; font-size: 32px; font-weight: 800; letter-spacing: 8px; color: #008f6f;">${code}</span>
              </div>
              <p style="color: #6b7280; font-size: 12px; line-height: 1.5; margin-bottom: 0;">If you did not request this, please secure your account immediately.</p>
            </div>
            <div style="background: #f9fafb; padding: 16px 24px; border-top: 1px solid #e5e7eb; text-align: center;">
              <p style="color: #9ca3af; font-size: 11px; margin: 0;">© 2026 QChat+. All rights reserved.</p>
            </div>
          </div>
        `,
        headers: {
          'X-Entity-Ref-ID': Date.now().toString()
        }
      }).catch(e => {
        console.error("Background send code email error:", e);
      });

      res.json({ success: true });
    } catch (e) {
      console.error("Send code email setup error:", e);
      res.status(500).json({ error: "Failed to setup email" });
    }
  });

  // =========================================================================
  // DEVICE SESSION CONTROL & REMOTE REVOCATION API
  // =========================================================================
  const activeSessionsRegistry = new Map<string, {
    userId: string;
    sessionId: string;
    deviceName: string;
    deviceType: string;
    ipAddress: string;
    location: string;
    status: 'active' | 'revoked';
    lastActive: number;
    userAgent: string;
  }>();

  const userKnownDeviceFingerprints = new Map<string, Set<string>>();

  app.post("/api/sessions/register", (req, res) => {
    try {
      const { userId, sessionId, deviceName, deviceType, browser, os, userAgent } = req.body;
      if (!userId || !sessionId) {
        return res.status(400).json({ success: false, error: "userId and sessionId are required" });
      }

      let clientIp = (req.headers['x-forwarded-for'] as string)?.split(',')[0]?.trim() || 
                     (req.headers['x-real-ip'] as string) || 
                     req.socket.remoteAddress || 
                     '102.215.18.42';
      
      if (clientIp === '::1' || clientIp === '127.0.0.1' || clientIp.startsWith('::ffff:127.')) {
        clientIp = '102.215.18.42';
      }

      const countryHeader = req.headers['cf-ipcountry'] || req.headers['x-appengine-country'];
      const cityHeader = req.headers['cf-ipcity'] || req.headers['x-appengine-city'];
      let location = 'Mogadishu, Somalia';
      if (cityHeader && countryHeader) {
        location = `${cityHeader}, ${countryHeader}`;
      } else if (countryHeader) {
        location = `${countryHeader}`;
      }

      const fingerprint = `${deviceName || 'device'}_${deviceType || 'unknown'}_${os || 'os'}`;
      let knownSet = userKnownDeviceFingerprints.get(userId);
      let isNew = false;
      if (!knownSet) {
        knownSet = new Set<string>();
        userKnownDeviceFingerprints.set(userId, knownSet);
        knownSet.add(fingerprint);
        isNew = false;
      } else if (!knownSet.has(fingerprint)) {
        isNew = true;
        knownSet.add(fingerprint);
      }

      activeSessionsRegistry.set(sessionId, {
        userId,
        sessionId,
        deviceName: deviceName || 'Unknown Device',
        deviceType: deviceType || 'computer',
        ipAddress: clientIp,
        location,
        status: 'active',
        lastActive: Date.now(),
        userAgent: userAgent || ''
      });

      console.log(`[SESSION REGISTERED] User: ${userId} | Device: ${deviceName} | IP: ${clientIp} | New: ${isNew}`);

      res.json({
        success: true,
        isNew,
        session: {
          sessionId,
          ipAddress: clientIp,
          location
        }
      });
    } catch (err: any) {
      console.error("Session register error:", err);
      res.status(500).json({ success: false, error: err.message });
    }
  });

  app.post("/api/sessions/revoke", (req, res) => {
    try {
      const { userId, sessionId } = req.body;
      if (!userId || !sessionId) {
        return res.status(400).json({ success: false, error: "userId and sessionId are required" });
      }

      const existing = activeSessionsRegistry.get(sessionId);
      if (existing) {
        existing.status = 'revoked';
        existing.lastActive = Date.now();
      }

      console.log(`[SESSION REVOKED] User: ${userId} | Session: ${sessionId}`);
      res.json({ success: true, message: "Session revoked successfully" });
    } catch (err: any) {
      console.error("Session revoke error:", err);
      res.status(500).json({ success: false, error: err.message });
    }
  });

  app.post("/api/sessions/revoke-all-others", (req, res) => {
    try {
      const { userId, currentSessionId } = req.body;
      if (!userId || !currentSessionId) {
        return res.status(400).json({ success: false, error: "userId and currentSessionId are required" });
      }

      let count = 0;
      activeSessionsRegistry.forEach((sess, sessId) => {
        if (sess.userId === userId && sessId !== currentSessionId && sess.status === 'active') {
          sess.status = 'revoked';
          sess.lastActive = Date.now();
          count++;
        }
      });

      console.log(`[SESSIONS REVOKE ALL OTHERS] User: ${userId} | Revoked: ${count}`);
      res.json({ success: true, count, message: `Revoked ${count} other sessions` });
    } catch (err: any) {
      console.error("Session revoke all error:", err);
      res.status(500).json({ success: false, error: err.message });
    }
  });

  // Escrow Server - Xeerka Lacag-sii-daynta API (PAID -> HELD -> SHIPPED -> DELIVERED -> INSPECTION -> RELEASED | DISPUTED | REFUNDED)
  app.use("/api/escrow", createEscrowRouter());
  app.use("/api/carriers", createCarrierRouter());
  app.use("/api/universal-inbox", createUniversalInboxRouter());
  app.use("/api/wallet-pin", createWalletPinRouter());
  app.use("/api/auth", createPasswordResetRouter());

  // Strict API 404 handler - prevents API calls from falling through to HTML index.html
  app.all("/api/*", (req, res) => {
    res.status(404).json({
      success: false,
      error: `API route not found: ${req.method} ${req.originalUrl || req.path}`
    });
  });

  // Explicit PWA manifest and service worker routes with strict headers
  app.get("/manifest.json", (req, res) => {
    res.setHeader("Content-Type", "application/manifest+json; charset=utf-8");
    res.setHeader("Cache-Control", "no-cache, no-store, must-revalidate");
    res.sendFile(path.join(process.cwd(), "public", "manifest.json"));
  });

  app.get("/sw.js", (req, res) => {
    res.setHeader("Content-Type", "application/javascript; charset=utf-8");
    res.setHeader("Service-Worker-Allowed", "/");
    res.setHeader("Cache-Control", "no-cache, no-store, must-revalidate");
    res.sendFile(path.join(process.cwd(), "public", "sw.js"));
  });

  // Vite middleware for development or graceful fallback if production dist is missing
  const distPath = path.join(process.cwd(), 'dist');
  const hasDist = fs.existsSync(path.join(distPath, 'index.html'));

  const isDev = process.env.NODE_ENV === "development" || process.env.npm_lifecycle_event === "dev";

  if (isDev || !hasDist) {
    console.log(`[Server] Mounting Vite middleware (NODE_ENV=${process.env.NODE_ENV}, hasDist=${hasDist})`);
    let viteInitError: unknown = null;
    const vitePromise = import("vite")
      .then(({ createServer: createViteServer }) =>
        createViteServer({
          server: {
            middlewareMode: true,
            hmr: false,
            ws: false,
          },
          appType: "spa",
        })
      )
      .catch((err) => {
        viteInitError = err;
        console.error("[Server] Vite initialization error:", err);
        return null;
      });

    app.use(async (req, res, next) => {
      const vite = await vitePromise;
      if (!vite) {
        return next(viteInitError || new Error("Vite server failed to initialize"));
      }
      vite.middlewares(req, res, next);
    });
  } else {
    console.log(`[Server] Serving production static files from ${distPath}`);
    app.use(express.static(distPath));
    app.get('*', (req, res) => {
      res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  // Primary server listens on port 3000 (required for Cloud Run health checks, reverse proxy, and dev iFrame)
  let bindRetries = 0;
  const listenWithRetry = () => {
    const server = app.listen(PRIMARY_PORT, "0.0.0.0", () => {
      console.log(`[Server] Primary server listening on http://0.0.0.0:${PRIMARY_PORT}`);
    });

    server.on("error", (err: any) => {
      if (err.code === "EADDRINUSE" && bindRetries < 5) {
        bindRetries += 1;
        console.warn(`[Server] Port ${PRIMARY_PORT} busy during restart, retrying (${bindRetries}/5)...`);
        setTimeout(listenWithRetry, 400);
      } else if (err.code === "EADDRINUSE") {
        console.warn(`[Server] Port ${PRIMARY_PORT} is currently in use, will yield to active process.`);
      } else {
        console.error("[Server] Primary server error:", err);
      }
    });
  };

  listenWithRetry();
}

startServer();
