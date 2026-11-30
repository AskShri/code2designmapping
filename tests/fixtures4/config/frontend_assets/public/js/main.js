/* global window, document */
// first-party browser script served by express.static
document.getElementById('load').addEventListener('click', () => {
  const url = window.location.origin + '/health';
  fetch(url).then((r) => r.text()).then((t) => { document.body.textContent = t; });
});
