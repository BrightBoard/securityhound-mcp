(function () {
  'use strict';
  var notice = document.getElementById('launch-notice');
  var timer = null;

  document.addEventListener('click', function (ev) {
    var link = ev.target && ev.target.closest ? ev.target.closest('a[data-copy]') : null;
    if (!link) return;
    var endpoint = link.getAttribute('data-copy');
    var appName = link.getAttribute('data-app') || link.textContent.trim();
    if (!endpoint) return;

    if (notice && timer) clearTimeout(timer);
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(endpoint).then(function () {
        if (notice) {
          notice.textContent = 'Copied for ' + appName + '. Paste it in and let the Hound loose.';
          timer = setTimeout(function () { notice.textContent = ''; }, 4000);
        }
      }).catch(function () {
        if (notice) notice.textContent = 'Paste this MCP URL in ' + appName + ': ' + endpoint;
      });
    } else if (notice) {
      notice.textContent = 'Paste this MCP URL in ' + appName + ': ' + endpoint;
    }
  });
})();
