// Used by Render or local dev. Run: node server.js
// On Vercel this file is ignored — api/ai.js handles it instead.
import express from "express";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const app = express();
app.use(express.json());

// Serve built frontend
app.use(express.static(join(__dirname, "dist")));

// Proxy to Gemini
app.post("/api/ai", async (req, res) => {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) return res.status(500).json({ error: "GEMINI_API_KEY not set" });

  const { system, messages } = req.body;

  // Translate to Gemini format
  const geminiBody = {
    contents: (messages || []).map((m) => ({
      role: m.role === "assistant" ? "model" : "user",
      parts: [{ text: m.content }],
    })),
    systemInstruction: system ? { parts: [{ text: system }] } : undefined,
    generationConfig: {
      maxOutputTokens: 1024,
      temperature: 0.2,
    },
  };

  try {
    const response = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=${apiKey}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(geminiBody),
      }
    );

    const data = await response.json();

    if (!response.ok) {
      return res.status(response.status).json({ error: data.error?.message || "Gemini API error" });
    }

    // Translate back to our format
    const text = data.candidates?.[0]?.content?.parts?.[0]?.text || "No response.";
    res.status(200).json({ content: [{ text }] });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// SPA fallback
app.get("*path", (_, res) => res.sendFile(join(__dirname, "dist", "index.html")));

const PORT = process.env.PORT || 3001;
app.listen(PORT, () => console.log(`consec-web running on :${PORT}`));
