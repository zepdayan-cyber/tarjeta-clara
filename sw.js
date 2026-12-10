/* Tarjeta Clara: recibe los avisos y los muestra en el celular. */
self.addEventListener("install", function () { self.skipWaiting(); });
self.addEventListener("activate", function (e) { e.waitUntil(self.clients.claim()); });

self.addEventListener("push", function (e) {
  var d = {};
  try { d = e.data ? e.data.json() : {}; } catch (err) { d = { title: e.data ? e.data.text() : "" }; }
  var title = d.title || "Tarjeta Clara";
  e.waitUntil(self.registration.showNotification(title, {
    body: d.body || "Abre Tarjeta Clara para ver el detalle.",
    icon: "icons/icon-192.png",
    badge: "icons/badge-96.png",
    tag: d.tag || "tc",
    lang: "es-PE",
    data: { url: d.url || "./" }
  }));
});

self.addEventListener("notificationclick", function (e) {
  e.notification.close();
  var url = self.registration.scope + "#avisos";
  e.waitUntil(self.clients.matchAll({ type: "window", includeUncontrolled: true }).then(function (list) {
    for (var i = 0; i < list.length; i++) {
      if (list[i].url.indexOf(self.registration.scope) === 0 && "focus" in list[i]) {
        list[i].postMessage({ tab: "avisos" });
        return list[i].focus();
      }
    }
    return self.clients.openWindow(url);
  }));
});
