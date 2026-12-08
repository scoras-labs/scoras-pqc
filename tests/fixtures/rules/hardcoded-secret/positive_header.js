// Credentials of a request written in the source.
export const orders = () =>
  fetch("https://partner.example.com/orders", {
    headers: { Authorization: "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJyZXBvcnRzIiwiaWF0IjoxNzY1MTUyMDAwfQ.BwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSY" },
  });

export const invoices = () =>
  fetch("https://partner.example.com/invoices", {
    headers: { Authorization: "Basic cmVwb3J0czprN1FtMnhXcDlMclQ=" },
  });
