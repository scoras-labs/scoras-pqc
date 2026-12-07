import { hashPassword, signInternal } from "../src/auth/session";

const password = "test-password-123";
const secret = "0123456789abcdef0123456789abcdef";

test("hashes a password", () => {
  expect(hashPassword(password)).toHaveLength(40);
});

test("signs an internal token", () => {
  expect(signInternal({ sub: "u1" }, secret)).toBeTruthy();
});
