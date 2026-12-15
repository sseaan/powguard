const widget = document.getElementById("cw");
const box = document.getElementById("result");
widget.addEventListener("solve", e => {
  box.className = "ok";
  const token = document.createElement("token");
  token.textContent = e.detail.token;
  box.replaceChildren("验证成功，请将下方 token 交给 Twikoo siteverify。", token);
});
widget.addEventListener("error", e => {
  if (!e.detail?.isCap) return;
  box.className = "bad";
  box.textContent = "验证失败：" + (e.detail.message || "unknown");
});
