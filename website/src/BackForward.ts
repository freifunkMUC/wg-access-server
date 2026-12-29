// A browser may keep a page it navigated away from, as it was, and show it
// again on Back without asking the server. After signing out that brought the
// signed-in page back with everything on it: devices, keys, recovery codes
// just shown. A page that comes back that way is loaded again instead, which
// asks the server - and leads to the sign-in page for somebody signed out.
export function reloadWhenRestored(target: Window) {
  target.addEventListener('pageshow', (event) => {
    if ((event as PageTransitionEvent).persisted) {
      target.location.reload();
    }
  });
}
