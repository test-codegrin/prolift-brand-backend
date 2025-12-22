import CryptoJS from "crypto-js";

const SECRET_KEY =
  process.env.AES_SECRET_KEY ||
  "Q9fJ2u1yR8kZb0SxN4p5mLwC7H+Eo6aTqD3rVnYI8U=";

/* ENCRYPT JSON → STRING */
export const encryptData = (data) => {
  return CryptoJS.AES.encrypt(
    JSON.stringify(data),
    SECRET_KEY
  ).toString();
};

/* DECRYPT STRING → JSON */
export const decryptData = (cipherText) => {
  const bytes = CryptoJS.AES.decrypt(cipherText, SECRET_KEY);
  const decryptedText = bytes.toString(CryptoJS.enc.Utf8);

  if (!decryptedText) {
    throw new Error("Decryption failed");
  }

  return JSON.parse(decryptedText);
};