import express from "express";
import { getUserProfile } from "../controller/userController.js";
import { userAuth } from "../middleware/userAuth.js";

const router = express.Router();

// Protected route
router.get("/details", userAuth, getUserProfile);

export default router;
