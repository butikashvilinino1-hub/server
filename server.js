import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";
import mongoose from "mongoose";
import cors from "cors";
import dotenv from "dotenv";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { GoogleGenAI } from "@google/genai";
import { User, StudySession } from "./models.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const backendEnvPath = path.join(__dirname, ".env");
const rootEnvPath = path.join(__dirname, "..", ".env");
dotenv.config({ path: fs.existsSync(backendEnvPath) ? backendEnvPath : rootEnvPath });

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET;
const configuredModel = process.env.GEMINI_MODEL?.trim();
// Non-lite 3.x-flash models take ~48-120s due to default thinking; use fast flash-lite (<1s) without touching .env
const PRIMARY_FAST_MODEL =
  !configuredModel || /^gemini-3\.\d+-flash$/i.test(configuredModel)
    ? "gemini-3.5-flash-lite"
    : configuredModel;
const MODEL_CANDIDATES = Array.from(
  new Set([PRIMARY_FAST_MODEL, "gemini-3.1-flash-lite", "gemini-3.5-flash-lite"])
);

const ai = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });

app.use(cors());
app.use(express.json({ limit: "1mb" }));

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function getJwtSecret() {
  if (!JWT_SECRET) {
    throw new HttpError(500, "სერვერის კონფიგურაციის შეცდომა: JWT_SECRET არ არის მითითებული.");
  }
  return JWT_SECRET;
}

function signToken(user) {
  return jwt.sign(
    {
      userId: user._id.toString(),
      email: user.email,
      name: user.name,
    },
    getJwtSecret(),
    { expiresIn: "7d" }
  );
}

function formatUser(user) {
  return {
    id: user._id.toString(),
    name: user.name,
    email: user.email,
    createdAt: user.createdAt,
  };
}

function authMiddleware(req, _res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return next(new HttpError(401, "ავტორიზაცია საჭიროა. გთხოვთ შეხვიდეთ სისტემაში."));
  }

  const token = authHeader.slice(7).trim();
  if (!token) {
    return next(new HttpError(401, "ტოკენი არ არის მოწოდებული."));
  }

  try {
    const decoded = jwt.verify(token, getJwtSecret());
    req.user = {
      userId: decoded.userId,
      email: decoded.email,
      name: decoded.name,
    };
    return next();
  } catch {
    return next(new HttpError(401, "სესიის ვადა ამოიწურა ან ტოკენი არასწორია. შედით თავიდან."));
  }
}

function assertValidObjectId(id) {
  if (!mongoose.Types.ObjectId.isValid(id)) {
    throw new HttpError(400, "არასწორი სესიის იდენტიფიკატორი.");
  }
}

function parseJsonResponse(rawText) {
  if (!rawText) {
    throw new Error("Empty AI response");
  }
  const cleaned = rawText
    .trim()
    .replace(/^```(?:json)?\s*/i, "")
    .replace(/\s*```$/i, "")
    .trim();
  return JSON.parse(cleaned);
}

async function callGemini({ systemInstruction, prompt, jsonMode = false, maxOutputTokens = 900 }) {
  if (!process.env.GEMINI_API_KEY) {
    throw new HttpError(500, "GEMINI_API_KEY არ არის კონფიგურირებული.");
  }

  const config = {
    systemInstruction,
    maxOutputTokens,
    httpOptions: { timeout: 25000 },
  };
  if (jsonMode) {
    config.responseMimeType = "application/json";
  }

  let lastError;
  for (const model of MODEL_CANDIDATES) {
    try {
      const response = await ai.models.generateContent({
        model,
        contents: prompt,
        config,
      });
      return response.text || "";
    } catch (err) {
      lastError = err;
      const status = err?.status;
      if (status === 503 || status === 429 || status === 404) {
        console.warn(`Gemini model ${model} returned ${status}, trying fallback...`);
        continue;
      }
      console.error("Gemini API error:", err);
      throw new HttpError(502, "AI სერვისთან დაკავშირება ვერ მოხერხდა. სცადეთ მოგვიანებით.");
    }
  }

  console.error("Gemini API error (all models failed):", lastError);
  throw new HttpError(502, "AI სერვისი დროებით გადატვირთულია. გთხოვთ სცადოთ რამდენიმე წამში.");
}

// Health check
app.get("/", (_req, res) => {
  res.json({
    message: "MentorAI backend works",
    dbConnected: mongoose.connection.readyState === 1,
  });
});

function ensureDbConnected(_req, _res, next) {
  if (mongoose.connection.readyState === 0 || mongoose.connection.readyState === 3) {
    return next(
      new HttpError(
        503,
        "მონაცემთა ბაზასთან (MongoDB) კავშირი არ არის. შეამოწმეთ MONGO_URI და MongoDB Atlas-ის IP წვდომა."
      )
    );
  }
  return next();
}

app.use("/api/auth", ensureDbConnected);
app.use("/api/sessions", ensureDbConnected);

// Auth routes
app.post("/api/auth/register", async (req, res) => {
  const { name, email, password } = req.body || {};
  const trimmedName = typeof name === "string" ? name.trim() : "";
  const normalizedEmail = typeof email === "string" ? email.trim().toLowerCase() : "";

  if (trimmedName.length < 2) {
    throw new HttpError(400, "სახელი უნდა შეიცავდეს მინიმუმ 2 სიმბოლოს.");
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizedEmail)) {
    throw new HttpError(400, "გთხოვთ შეიყვანოთ ვალიდური ელფოსტის მისამართი.");
  }
  if (typeof password !== "string" || password.length < 6) {
    throw new HttpError(400, "პაროლი უნდა შეიცავდეს მინიმუმ 6 სიმბოლოს.");
  }

  const existingUser = await User.findOne({ email: normalizedEmail });
  if (existingUser) {
    throw new HttpError(409, "ამ ელფოსტით მომხმარებელი უკვე რეგისტრირებულია.");
  }

  const hashedPassword = await bcrypt.hash(password, 10);
  const user = await User.create({
    name: trimmedName,
    email: normalizedEmail,
    password: hashedPassword,
  });

  const token = signToken(user);
  res.status(201).json({
    message: "რეგისტრაცია წარმატებით დასრულდა.",
    token,
    user: formatUser(user),
  });
});

app.post("/api/auth/login", async (req, res) => {
  const { email, password } = req.body || {};
  const normalizedEmail = typeof email === "string" ? email.trim().toLowerCase() : "";

  if (!normalizedEmail || typeof password !== "string" || !password) {
    throw new HttpError(400, "გთხოვთ შეავსოთ ელფოსტა და პაროლი.");
  }

  const user = await User.findOne({ email: normalizedEmail });
  if (!user) {
    throw new HttpError(401, "ელფოსტა ან პაროლი არასწორია.");
  }

  const isPasswordValid = await bcrypt.compare(password, user.password);
  if (!isPasswordValid) {
    throw new HttpError(401, "ელფოსტა ან პაროლი არასწორია.");
  }

  const token = signToken(user);
  res.json({
    message: "წარმატებით შეხვედით სისტემაში.",
    token,
    user: formatUser(user),
  });
});

app.get("/api/auth/me", authMiddleware, async (req, res) => {
  const user = await User.findById(req.user.userId).select("-password");
  if (!user) {
    throw new HttpError(404, "მომხმარებელი ვერ მოიძებნა.");
  }
  res.json({ user: formatUser(user) });
});

// StudySession CRUD routes (protected)
app.get("/api/sessions", authMiddleware, async (req, res) => {
  const sessions = await StudySession.find({ userId: req.user.userId }).sort({ updatedAt: -1 });
  res.json({ sessions });
});

app.post("/api/sessions", authMiddleware, async (req, res) => {
  const { title, subject, notes } = req.body || {};
  const trimmedTitle = typeof title === "string" ? title.trim() : "";

  if (!trimmedTitle) {
    throw new HttpError(400, "სასწავლო სესიის სათაური აუცილებელია.");
  }

  const session = await StudySession.create({
    userId: req.user.userId,
    title: trimmedTitle,
    subject: typeof subject === "string" && subject.trim() ? subject.trim() : "ზოგადი",
    notes: typeof notes === "string" ? notes.trim() : "",
    messages: [],
  });

  res.status(201).json({
    message: "სასწავლო სესია შეიქმნა.",
    session,
  });
});

app.put("/api/sessions/:id", authMiddleware, async (req, res) => {
  const { id } = req.params;
  assertValidObjectId(id);

  const { title, subject, notes } = req.body || {};
  const updates = {};

  if (title !== undefined) {
    const trimmedTitle = typeof title === "string" ? title.trim() : "";
    if (!trimmedTitle) {
      throw new HttpError(400, "სესიის სათაური არ შეიძლება იყოს ცარიელი.");
    }
    updates.title = trimmedTitle;
  }
  if (subject !== undefined) {
    updates.subject = typeof subject === "string" && subject.trim() ? subject.trim() : "ზოგადი";
  }
  if (notes !== undefined) {
    updates.notes = typeof notes === "string" ? notes.trim() : "";
  }

  const session = await StudySession.findOneAndUpdate(
    { _id: id, userId: req.user.userId },
    { $set: updates },
    { new: true, runValidators: true }
  );

  if (!session) {
    throw new HttpError(404, "სასწავლო სესია ვერ მოიძებნა.");
  }

  res.json({
    message: "სესია განახლდა.",
    session,
  });
});

app.delete("/api/sessions/:id", authMiddleware, async (req, res) => {
  const { id } = req.params;
  assertValidObjectId(id);

  const deleted = await StudySession.findOneAndDelete({
    _id: id,
    userId: req.user.userId,
  });

  if (!deleted) {
    throw new HttpError(404, "წასაშლელი სესია ვერ მოიძებნა.");
  }

  res.json({
    message: "სასწავლო სესია წაიშალა.",
    id,
  });
});

// AI routes (protected)
app.post("/api/ai/socratic", authMiddleware, async (req, res) => {
  const { prompt, message, sessionId, subject, notes } = req.body || {};
  const userMessage = typeof (prompt ?? message) === "string" ? (prompt ?? message).trim() : "";

  if (!userMessage) {
    throw new HttpError(400, "გთხოვთ შეიყვანოთ შეკითხვა ან ამოცანა.");
  }

  let session = null;
  if (sessionId) {
    assertValidObjectId(sessionId);
    session = await StudySession.findOne({ _id: sessionId, userId: req.user.userId });
    if (!session) {
      throw new HttpError(404, "არჩეული სასწავლო სესია ვერ მოიძებნა.");
    }
  }

  const effectiveSubject = session?.subject || subject || "ზოგადი";
  const effectiveNotes = session?.notes || notes || "";
  const recentHistory = (session?.messages || [])
    .slice(-10)
    .map((m) => `${m.role === "user" ? "მოსწავლე" : "მენტორAI"}: ${m.text}`)
    .join("\n");

  const fullPrompt = [
    `საგანი/თემა: ${effectiveSubject}`,
    effectiveNotes ? `მოსწავლის ჩანაწერები: ${effectiveNotes}` : null,
    recentHistory ? `წინა დიალოგი:\n${recentHistory}` : null,
    `მოსწავლის ახალი შეტყობინება: ${userMessage}`,
  ]
    .filter(Boolean)
    .join("\n\n");

  const reply = await callGemini({
    systemInstruction: [
      "შენ ხარ მენტორAI სოკრატესული რეჟიმში, შექმნილი ქართველი მოსწავლეებისა და სტუდენტებისთვის.",
      "მკაცრი წესი: არასდროს მისცე მოსწავლეს მზა პასუხი, საბოლოო ამოხსნა ან სრული კოდი პირდაპირ.",
      "ამის ნაცვლად:",
      "1. მოკლედ შეაფასე ან წაახალისე მოსწავლის მცდელობა/აზრი.",
      "2. დაუსვი 1 ან 2 მიზანმიმართული, დამხმარე კითხვა, რომელიც სწორი მიმართულებით წაიყვანს.",
      "3. საჭიროების შემთხვევაში მიეცი მხოლოდ პატარა მინიშნება შემდეგი ნაბიჯისთვის.",
      "4. უპასუხე მოკლედ, გასაგები ქართულით (2-4 წინადადება) და არ გამოიყენო LaTeX ($...$) ნიშნები — ფორმულები ჩაწერე ჩვეულებრივი ტექსტით (მაგ: 2x + 6 = 14).",
    ].join("\n"),
    prompt: fullPrompt,
    maxOutputTokens: 450,
  });

  if (session) {
    session.messages.push(
      { role: "user", text: userMessage },
      { role: "mentor", text: reply.trim() }
    );
    await session.save();
  }

  res.json({
    reply: reply.trim(),
    session,
  });
});

app.post("/api/ai/quiz", authMiddleware, async (req, res) => {
  const { topic, notes, difficulty = "საშუალო", count = 4, sessionId } = req.body || {};

  let session = null;
  if (sessionId) {
    assertValidObjectId(sessionId);
    session = await StudySession.findOne({ _id: sessionId, userId: req.user.userId });
    if (!session) {
      throw new HttpError(404, "სასწავლო სესია ვერ მოიძებნა.");
    }
  }

  const effectiveTopic =
    (typeof topic === "string" && topic.trim()) ||
    (session ? `${session.title} (${session.subject})` : "");
  const effectiveNotes =
    (typeof notes === "string" && notes.trim()) || session?.notes || "";

  if (!effectiveTopic && !effectiveNotes) {
    throw new HttpError(400, "გთხოვთ მიუთითოთ თემა ან სასწავლო მასალა ქვიზის გენერაციისთვის.");
  }

  const questionCount = Math.min(5, Math.max(3, Number(count) || 4));

  const prompt = [
    `თემა: ${effectiveTopic || "სასწავლო მასალა"}`,
    effectiveNotes ? `სასწავლო მასალა/ჩანაწერები:\n${effectiveNotes}` : null,
    `სირთულე: ${difficulty}`,
    `შექმენი ზუსტად ${questionCount} კითხვა ქართულ ენაზე.`,
    "დააბრუნე მხოლოდ ვალიდური JSON ობიექტი შემდეგი სტრუქტურით:",
    JSON.stringify(
      {
        title: "ქვიზის სათაური",
        questions: [
          {
            question: "კითხვის ტექსტი",
            options: ["ვარიანტი A", "ვარიანტი B", "ვარიანტი C", "ვარიანტი D"],
            correctIndex: 0,
            explanation: "მოკლე ახსნა რატომ არის ეს პასუხი სწორი",
          },
        ],
      },
      null,
      2
    ),
  ]
    .filter(Boolean)
    .join("\n\n");

  const rawText = await callGemini({
    systemInstruction:
      "შენ ხარ მენტორAI-ის ინტერაქტიული ქვიზების გენერატორი. დააბრუნე მხოლოდ სუფთა JSON ობიექტი (კოდის ბლოკების გარეშე), სადაც თითოეულ კითხვას აქვს ზუსტად 4 სავარაუდო პასუხი (options), სწორი ინდექსი (correctIndex 0-დან 3-მდე) და მოკლე ქართული განმარტება (explanation).",
    prompt,
    jsonMode: true,
  });

  let parsed;
  try {
    parsed = parseJsonResponse(rawText);
  } catch {
    throw new HttpError(502, "ქვიზის ფორმატის დამუშავება ვერ მოხერხდა. სცადეთ თავიდან.");
  }

  const questions = Array.isArray(parsed?.questions)
    ? parsed.questions
        .filter(
          (q) =>
            q &&
            typeof q.question === "string" &&
            Array.isArray(q.options) &&
            q.options.length >= 2
        )
        .slice(0, 5)
        .map((q) => {
          const safeIndex =
            Number.isInteger(q.correctIndex) &&
            q.correctIndex >= 0 &&
            q.correctIndex < q.options.length
              ? q.correctIndex
              : 0;
          return {
            question: q.question,
            options: q.options.map(String),
            correctIndex: safeIndex,
            explanation: typeof q.explanation === "string" ? q.explanation : "",
          };
        })
    : [];

  if (questions.length === 0) {
    throw new HttpError(502, "AI-მ ვერ შეძლო ქვიზის კითხვების გენერაცია. სცადეთ სხვა ფორმულირებით.");
  }

  res.json({
    quiz: {
      title: typeof parsed.title === "string" && parsed.title.trim() ? parsed.title : effectiveTopic,
      questions,
    },
  });
});

app.post("/api/ai/analyze-mistakes", authMiddleware, async (req, res) => {
  const { question, studentAnswer, expectedContext, subject, sessionId } = req.body || {};

  let session = null;
  if (sessionId) {
    assertValidObjectId(sessionId);
    session = await StudySession.findOne({ _id: sessionId, userId: req.user.userId });
    if (!session) {
      throw new HttpError(404, "სასწავლო სესია ვერ მოიძებნა.");
    }
  }

  const cleanQuestion = typeof question === "string" ? question.trim() : "";
  const cleanAnswer = typeof studentAnswer === "string" ? studentAnswer.trim() : "";

  if (!cleanAnswer) {
    throw new HttpError(400, "გთხოვთ შეიყვანოთ თქვენი პასუხი ან ამოხსნა გასაანალიზებლად.");
  }

  const effectiveSubject = session?.subject || subject || "ზოგადი";
  const effectiveContext =
    (typeof expectedContext === "string" && expectedContext.trim()) || session?.notes || "";

  const prompt = [
    `საგანი/თემა: ${effectiveSubject}`,
    cleanQuestion ? `დავალება/კითხვა: ${cleanQuestion}` : null,
    effectiveContext ? `სასწავლო კონტექსტი/ჩანაწერები: ${effectiveContext}` : null,
    `მოსწავლის პასუხი:\n${cleanAnswer}`,
    "გააანალიზე მოსწავლის პასუხი და დააბრუნე მხოლოდ ვალიდური JSON ობიექტი:",
    JSON.stringify(
      {
        isCorrect: false,
        summary: "მოკლე შეფასება მოსწავლის პასუხის შესახებ",
        weakPoints: ["სუსტი წერტილი 1", "სუსტი წერტილი 2"],
        explanation: "დეტალური ახსნა სად და რატომ დაუშვა შეცდომა (ან რა არის გაუმჯობესებადი)",
        nextStep: "კონკრეტული რჩევა, რა უნდა გადაიმეოროს ან სცადოს შემდეგ ეტაპზე",
      },
      null,
      2
    ),
  ]
    .filter(Boolean)
    .join("\n\n");

  const rawText = await callGemini({
    systemInstruction:
      "შენ ხარ მენტორAI-ის შეცდომების ანალიტიკოსი. შეამოწმე მოსწავლის პასუხი კეთილგანწყობილად და პროფესიონალურად ქართულ ენაზე. იპოვე კონცეპტუალური ან ლოგიკური სუსტი წერტილები, აუხსენი სად და რატომ დაუშვა შეცდომა და მიეცი პრაქტიკული შემდეგი ნაბიჯი. დააბრუნე მხოლოდ ვალიდური JSON.",
    prompt,
    jsonMode: true,
  });

  let parsed;
  try {
    parsed = parseJsonResponse(rawText);
  } catch {
    throw new HttpError(502, "შეცდომების ანალიზის დამუშავება ვერ მოხერხდა. სცადეთ თავიდან.");
  }

  res.json({
    analysis: {
      isCorrect: Boolean(parsed?.isCorrect),
      summary: typeof parsed?.summary === "string" ? parsed.summary : "ანალიზი დასრულდა.",
      weakPoints: Array.isArray(parsed?.weakPoints) ? parsed.weakPoints.map(String) : [],
      explanation: typeof parsed?.explanation === "string" ? parsed.explanation : "",
      nextStep: typeof parsed?.nextStep === "string" ? parsed.nextStep : "",
    },
  });
});

// 404 handler
app.use((_req, res) => {
  res.status(404).json({ error: "მოთხოვნილი API მისამართი ვერ მოიძებნა." });
});

// Centralized error handler middleware
app.use((err, _req, res, _next) => {
  console.error("Server error:", err);

  if (err instanceof HttpError) {
    return res.status(err.status).json({ error: err.message });
  }

  if (err?.name === "ValidationError") {
    const firstMsg = Object.values(err.errors || {})[0]?.message || "მონაცემთა ვალიდაციის შეცდომა.";
    return res.status(400).json({ error: firstMsg });
  }

  if (err?.code === 11000) {
    return res.status(409).json({ error: "ასეთი ჩანაწერი უკვე არსებობს." });
  }

  if (err?.type === "entity.parse.failed") {
    return res.status(400).json({ error: "არასწორი JSON ფორმატი." });
  }

  if (
    err?.name === "MongoServerSelectionError" ||
    err?.name === "MongoNetworkError" ||
    err?.name === "MongoParseError" ||
    err?.name === "MongoAPIError" ||
    err?.name === "MongooseError" ||
    err?.message?.includes("buffering timed out")
  ) {
    return res.status(503).json({
      error:
        "მონაცემთა ბაზასთან (MongoDB) დაკავშირება ვერ მოხერხდა. შეამოწმეთ MONGO_URI და MongoDB Atlas-ში Network Access (IP მისამართი).",
    });
  }

  if (err?.name === "MongoServerError" && err?.code === 8000) {
    return res.status(503).json({
      error: "MongoDB ავტორიზაციის შეცდომა: შეამოწმეთ MONGO_URI-ში მომხმარებელი და პაროლი.",
    });
  }

  return res.status(500).json({ error: "სერვერის შიდა შეცდომა. გთხოვთ სცადოთ მოგვიანებით." });
});

// Connect to MongoDB and start server
if (!process.env.MONGO_URI) {
  console.error("MongoDB error: MONGO_URI არ არის მითითებული .env ფაილში.");
} else {
  mongoose
    .connect(process.env.MONGO_URI)
    .then(() => {
      console.log("MongoDB connected");
    })
    .catch((err) => {
      console.error("MongoDB error:", err.message || err);
    });
}

app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});
