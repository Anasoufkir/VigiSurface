(function () {
  "use strict";
  var fmt = function (cents) {
    var e = cents / 100;
    return (e % 1 === 0 ? e.toFixed(0) : e.toFixed(2).replace(".", ",")).replace(/\B(?=(\d{3})+(?!\d))/g, " ") + " €";
  };

  // Menu mobile
  var burger = document.querySelector(".burger");
  var menu = document.getElementById("menu");
  if (burger && menu) {
    burger.addEventListener("click", function () {
      var open = menu.classList.toggle("open");
      burger.setAttribute("aria-expanded", open ? "true" : "false");
    });
    menu.addEventListener("click", function (e) {
      if (e.target.tagName === "A") { menu.classList.remove("open"); burger.setAttribute("aria-expanded", "false"); }
    });
  }

  // Bascule mensuel / annuel
  var setPeriode = function (p) {
    document.querySelectorAll(".billing-toggle button").forEach(function (b) {
      var on = b.getAttribute("data-periode") === p;
      b.classList.toggle("active", on);
      b.setAttribute("aria-pressed", on ? "true" : "false");
    });
    document.querySelectorAll(".price[data-" + p + "]").forEach(function (el) {
      var amount = el.querySelector(".amount");
      var per = el.querySelector(".per");
      if (amount) amount.textContent = el.getAttribute("data-" + p);
      if (per) per.textContent = per.getAttribute("data-" + p);
    });
  };
  document.querySelectorAll(".billing-toggle button").forEach(function (b) {
    b.addEventListener("click", function () { setPeriode(b.getAttribute("data-periode")); });
  });

  // Formulaire : texte, bouton et champs selon l'offre choisie
  document.querySelectorAll("[data-lead-form]").forEach(function (form) {
    var select = form.querySelector("[data-offre-select]");
    var hint = form.querySelector("[data-offre-hint]");
    var submit = form.querySelector("[data-submit-label]");
    var update = function () {
      var opt = select.options[select.selectedIndex];
      if (hint) hint.textContent = opt.getAttribute("data-hint");
      if (submit) submit.textContent = opt.getAttribute("data-cta");
      form.querySelectorAll("[data-show-for]").forEach(function (el) {
        el.hidden = el.getAttribute("data-show-for").split(" ").indexOf(select.value) < 0;
      });
      var dom = form.querySelector("input[name=domaine]");
      if (dom) dom.required = select.value !== "partenaire";
    };
    select.addEventListener("change", update);
    update();
    form.addEventListener("submit", function (e) {
      if (!form.checkValidity()) {
        e.preventDefault();
        form.classList.add("tried");
        var bad = form.querySelector(":invalid");
        if (bad) bad.focus();
      }
    });
  });

  // Calculateur Partenaire
  document.querySelectorAll("[data-calc]").forEach(function (box) {
    var paliers = JSON.parse(box.getAttribute("data-paliers"));
    var inputs = box.querySelectorAll("[data-calc-n]");
    var rows = document.querySelectorAll(".tier-table tbody tr");
    var update = function () {
      var n = {}, total = 0;
      inputs.forEach(function (i) { n[i.getAttribute("data-calc-n")] = Math.max(0, parseInt(i.value, 10) || 0); });
      var count = n.essentiel + n.complet + n.continu;
      var tier = paliers[0];
      paliers.forEach(function (p) { if (count >= p.low && (!p.high || count <= p.high)) tier = p; });
      ["essentiel", "complet", "continu"].forEach(function (k) { total += n[k] * tier[k]; });
      box.querySelector("[data-calc-total]").textContent = fmt(total);
      box.querySelector("[data-calc-detail]").textContent = count
        ? count + " client" + (count > 1 ? "s" : "") + (count > 1 ? " finaux" : " final") + " · palier " + tier.low + (tier.high ? " à " + tier.high : " et plus")
        : "Indiquez le nombre de clients par niveau.";
      rows.forEach(function (r) {
        var lo = parseInt(r.getAttribute("data-low"), 10), hi = parseInt(r.getAttribute("data-high"), 10);
        r.classList.toggle("current", count > 0 && count >= lo && (!hi || count <= hi));
      });
    };
    inputs.forEach(function (i) { i.addEventListener("input", update); });
    update();
  });
})();
