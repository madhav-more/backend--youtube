const express = require("express");
const router = express.Router();
const { register, login, refreshToken } = require("../controllers/auth.controller");
const { body } = require("express-validator");
const validate = require("../middleware/validate.middleware");

router.post(
  "/register",
  [
    body("email").isEmail(),
    body("password").isLength({ min: 6 }),
  ],
  validate,
  register
);

router.post("/login", login);
router.post("/refresh", refreshToken);

module.exports = router;