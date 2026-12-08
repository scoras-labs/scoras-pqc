// must not fire: the token of the caller, and the example of a guide,
// whose user and password are the words username and password:
//   Authorization: "Basic dXNlcm5hbWU6cGFzc3dvcmQ="
export const orders = (token) =>
  fetch("https://partner.example.com/orders", {
    headers: { Authorization: `Bearer ${token}` },
  });
