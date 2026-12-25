// Microsoft sends the sign-in answer here. Hand it to the FamVault window that opened this popup.
(function () {
  var search = location.search;
  var state = new URLSearchParams(search).get("state");
  try { var bc = new BroadcastChannel("famvault-auth"); bc.postMessage({ state: state, search: search }); bc.close(); } catch (e) { /* the opener also reads our address */ }
  history.replaceState(null, "", location.pathname); // don't leave the code in history
  setTimeout(function () { try { window.close(); } catch (e) { /* */ } }, 1500);
})();
