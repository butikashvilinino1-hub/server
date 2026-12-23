import mongoose from "mongoose";

const userSchema = new mongoose.Schema({
  name: {
    type: String,
    required: [true, "სახელი აუცილებელია"],
    trim: true,
    minlength: [2, "სახელი უნდა შეიცავდეს მინიმუმ 2 სიმბოლოს"],
  },
  email: {
    type: String,
    required: [true, "ელფოსტა აუცილებელია"],
    unique: true,
    lowercase: true,
    trim: true,
  },
  password: {
    type: String,
    required: [true, "პაროლი აუცილებელია"],
  },
  createdAt: {
    type: Date,
    default: Date.now,
  },
});

const messageSchema = new mongoose.Schema(
  {
    role: {
      type: String,
      enum: ["user", "mentor"],
      required: true,
    },
    text: {
      type: String,
      required: true,
      trim: true,
    },
    createdAt: {
      type: Date,
      default: Date.now,
    },
  },
  { _id: true }
);

const studySessionSchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    title: {
      type: String,
      required: [true, "სესიის სათაური აუცილებელია"],
      trim: true,
    },
    subject: {
      type: String,
      default: "ზოგადი",
      trim: true,
    },
    notes: {
      type: String,
      default: "",
      trim: true,
    },
    messages: {
      type: [messageSchema],
      default: [],
    },
  },
  {
    timestamps: { createdAt: "createdAt", updatedAt: "updatedAt" },
  }
);

export const User = mongoose.model("User", userSchema);
export const StudySession = mongoose.model("StudySession", studySessionSchema);
