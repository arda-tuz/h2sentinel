// Connection indicator, feed trimming and approval countdowns. All panel data arrives as server-rendered HTML via htmx SSE.
const FEED_MAX = 300;
const conn = () => document.getElementById("conn");
const setConn = (cls, text) => { const c = conn(); if (c) { c.className = "conn " + cls; c.textContent = text; } };

document.addEventListener("htmx:sseOpen", () => setConn("live", "live"));
document.addEventListener("htmx:sseError", () => setConn("down", "reconnecting"));

document.addEventListener("htmx:sseMessage", () => {
  const feed = document.getElementById("feed");
  while (feed && feed.children.length > FEED_MAX) feed.lastElementChild.remove();
});

function tick() {
  const now = Date.now() / 1000;
  document.querySelectorAll(".countdown[data-expires]").forEach((el) => {
    const left = Math.ceil(+el.dataset.expires - now);
    el.textContent = left > 0 ? `expires in ${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}` : "expired";
  });
}
setInterval(tick, 1000);
document.addEventListener("htmx:afterSwap", tick);
document.addEventListener("htmx:oobAfterSwap", tick);
tick();
