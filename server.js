import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import adminRoutes from "./routes/adminAuthRoutes.js";
import userAuthRoutes from "./routes/userAuthRoutes.js";
import { decryptRequest } from "./middleware/decryptRequest.js";
import { encryptResponse } from "./middleware/encryptResponse.js";
import userRoutes from "./routes/userRoutes.js";
dotenv.config();

const app = express();

// Middlewares
app.use(cors({
  origin: [
    "http://localhost:3000",
    "https://supranational-loan-nonaristocratically.ngrok-free.dev"
  ],
  credentials: true
}));
app.use(express.json());

// AES layer
app.use(decryptRequest);
app.use(encryptResponse);

// Routes
app.use("/api/admin", adminRoutes);
app.use("/api/user",userAuthRoutes)
// check
app.get("/", (req, res) => {
  res.send("Admin Auth Backend Running ");
});


app.use("/api/user", userRoutes);

const PORT = process.env.PORT || 5000;

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
