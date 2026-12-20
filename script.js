(function () {
  "use strict";

  var SERVICES = {
    "diagnostics": { name: "Диагностика", price: 900 },
    "laptop-cleanup": { name: "Чистка ноутбука", price: 1500 },
    "software-reinstall": { name: "Переустановка ПО", price: 1000 },
    "battery-replacement": { name: "Замена батареи", price: 2200 }
  };

  // «Новая» ставится при создании заявки, остальные статусы — только оператором.
  // Дублирует OPERATOR_STATUSES из server.py.
  var OPERATOR_STATUSES = ["Принята", "Ожидает", "Выполнена"];
  var STATUS_CLASSES = {
    "Новая": "badge-new",
    "Принята": "badge-accepted",
    "Ожидает": "badge-waiting",
    "Выполнена": "badge-done"
  };
  var ROLE_NAMES = { "user": "клиент", "operator": "оператор" };
  var LOGIN_PATTERN = /^[A-Za-z0-9_-]{3,20}$/;

  var form = document.getElementById("draft-form");
  var statusEl = document.getElementById("contact-status");
  var contactEl = document.getElementById("contact");
  var priceEl = document.getElementById("current-price-value");
  var draftEl = document.getElementById("draft");
  var draftFormCard = document.getElementById("draft-form-card");
  var draftCard = document.getElementById("draft-card");
  var sendBlock = document.getElementById("send-block");
  var sendButton = document.getElementById("send-button");
  var sendStatusEl = document.getElementById("send-status");

  var cabinetLoading = document.getElementById("cabinet-loading");
  var serverOffEl = document.getElementById("server-off");
  var authEl = document.getElementById("auth");
  var loginTab = document.getElementById("login-tab");
  var registerTab = document.getElementById("register-tab");
  var loginForm = document.getElementById("login-form");
  var loginEl = document.getElementById("login");
  var loginPasswordEl = document.getElementById("password");
  var loginStatusEl = document.getElementById("login-status");
  var loginButton = document.getElementById("login-button");
  var registerForm = document.getElementById("register-form");
  var registerLoginEl = document.getElementById("register-login");
  var registerPasswordEl = document.getElementById("register-password");
  var registerRepeatEl = document.getElementById("register-password-2");
  var registerStatusEl = document.getElementById("register-status");
  var registerButton = document.getElementById("register-button");
  var accountEl = document.getElementById("account");
  var accountNameEl = document.getElementById("account-name");
  var accountRoleEl = document.getElementById("account-role");
  var accountStatusEl = document.getElementById("account-status");
  var logoutButton = document.getElementById("logout-button");
  var passwordForm = document.getElementById("password-form");
  var oldPasswordEl = document.getElementById("old-password");
  var newPasswordEl = document.getElementById("new-password");
  var newPasswordRepeatEl = document.getElementById("new-password-2");
  var passwordStatusEl = document.getElementById("password-status");
  var passwordButton = document.getElementById("password-button");
  var myRequestsCard = document.getElementById("my-requests-card");
  var myRequestsStatusEl = document.getElementById("my-requests-status");
  var myRequestsEl = document.getElementById("my-requests");
  var refreshMyButton = document.getElementById("refresh-my-button");
  var allRequestsCard = document.getElementById("all-requests-card");
  var allRequestsStatusEl = document.getElementById("all-requests-status");
  var allRequestsEl = document.getElementById("all-requests");
  var refreshAllButton = document.getElementById("refresh-all-button");

  // Сервер есть, только когда страница открыта через «Запустить.cmd», а не двойным щелчком.
  var serverOn = window.location.protocol !== "file:";
  // Кто вошёл: { login, role }. Только в памяти страницы, в хранилища браузера не пишется.
  var user = null;

  var draft = null;

  function formatPrice(value) {
    return value.toLocaleString("ru-RU") + " ₽";
  }

  function selectedService() {
    var checked = form.querySelector('input[name="service"]:checked');
    return checked ? checked.value : null;
  }

  function showPrice() {
    var key = selectedService();
    if (!key || !SERVICES[key]) {
      priceEl.textContent = "услуга не выбрана";
      return;
    }
    priceEl.textContent = SERVICES[key].name + " — " + formatPrice(SERVICES[key].price);
  }

  function setStatus(message, type, contactFault) {
    statusEl.textContent = message || "";
    statusEl.className = "status" + (type ? " " + type : "");
    contactEl.setAttribute("aria-invalid", contactFault ? "true" : "false");
  }

  function clearDraft() {
    if (draft === null) {
      return;
    }
    draft = null;
    renderDraft();
    if (statusEl.className.indexOf("ok") !== -1) {
      setStatus("Данные изменились — соберите черновик заново.");
    }
  }

  function addRow(list, term, text) {
    var row = document.createElement("div");
    row.className = "draft-row";

    var termNode = document.createElement("dt");
    termNode.textContent = term;

    var desc = document.createElement("dd");
    desc.textContent = text;

    row.appendChild(termNode);
    row.appendChild(desc);
    list.appendChild(row);
  }

  function renderDraft() {
    sendStatusEl.textContent = "";
    sendStatusEl.className = "status";
    sendBlock.hidden = draft === null;

    if (!draft) {
      draftEl.innerHTML = '<p class="draft-empty" id="draft-empty">Черновик пока не собран.</p>';
      return;
    }

    var items = [
      ["Услуга", draft.serviceName],
      ["Цена за работу", formatPrice(draft.price)],
      ["Контакт", draft.contact]
    ];

    var list = document.createElement("dl");
    list.className = "draft-list";

    items.forEach(function (pair) {
      addRow(list, pair[0], pair[1]);
    });

    var note = document.createElement("p");
    note.className = "draft-note";
    note.textContent = "Черновик хранится только в памяти страницы и исчезнет после обновления.";

    draftEl.innerHTML = "";
    draftEl.appendChild(list);
    draftEl.appendChild(note);
  }

  form.addEventListener("submit", function (event) {
    event.preventDefault();

    var key = selectedService();
    var contact = contactEl.value.trim();

    if (!key) {
      setStatus("Сначала выберите услугу — без неё черновик не собрать.", "error", false);
      showPrice();
      return;
    }

    if (contact === "") {
      setStatus("Введите контакт, чтобы собрать черновик.", "error", true);
      contactEl.focus();
      return;
    }

    setStatus("Черновик собран.", "ok", false);
    draft = {
      key: key,
      serviceName: SERVICES[key].name,
      price: SERVICES[key].price,
      contact: contact
    };
    renderDraft();
  });

  form.addEventListener("change", function (event) {
    if (event.target.name === "service") {
      showPrice();
      clearDraft();
      if (contactEl.getAttribute("aria-invalid") === "true" && contactEl.value.trim() !== "") {
        setStatus("");
      }
    }
  });

  contactEl.addEventListener("input", function () {
    clearDraft();
    if (contactEl.getAttribute("aria-invalid") === "true" && contactEl.value.trim() !== "") {
      setStatus("");
    }
  });

  // --- личный кабинет ---

  function element(tag, className, text) {
    var node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined) {
      node.textContent = text;
    }
    return node;
  }

  function showNote(node, message, type) {
    node.textContent = message || "";
    node.className = "status" + (type ? " " + type : "");
  }

  function setBusy(button, busy) {
    button.disabled = busy;
    button.setAttribute("aria-busy", busy ? "true" : "false");
  }

  function api(method, path, body, done) {
    var options = {
      method: method,
      credentials: "same-origin",
      headers: { "Accept": "application/json" }
    };

    if (body) {
      options.headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(body);
    }

    fetch(path, options).then(function (response) {
      return response.text().then(function (text) {
        var data = null;
        try {
          data = text ? JSON.parse(text) : null;
        } catch (error) {
          data = null;
        }
        return { status: response.status, data: data };
      });
    }).then(function (result) {
      done(null, result.data, result.status);
    }, function () {
      done(new Error("Сервер не отвечает. Запустите портал через «Запустить.cmd» и обновите страницу."), null, 0);
    });
  }

  function problemText(error, data) {
    if (error) {
      return error.message;
    }
    return (data && data.error) || "Действие не выполнено. Попробуйте ещё раз.";
  }

  function renderAccount() {
    var loggedIn = user !== null;
    var isOperator = loggedIn && user.role === "operator";

    cabinetLoading.hidden = true;
    serverOffEl.hidden = serverOn;
    authEl.hidden = !serverOn || loggedIn;
    accountEl.hidden = !loggedIn;
    draftFormCard.hidden = isOperator;
    draftCard.hidden = isOperator;
    myRequestsCard.hidden = !(loggedIn && !isOperator);
    allRequestsCard.hidden = !isOperator;

    if (loggedIn) {
      accountNameEl.textContent = user.login;
      accountRoleEl.textContent = ROLE_NAMES[user.role] ? " (" + ROLE_NAMES[user.role] + ")" : "";
    }
  }

  function showAuthTab(name) {
    var loginSelected = name === "login";
    loginTab.setAttribute("aria-selected", loginSelected ? "true" : "false");
    registerTab.setAttribute("aria-selected", loginSelected ? "false" : "true");
    loginForm.hidden = !loginSelected;
    registerForm.hidden = loginSelected;
  }

  // Сеанс кончился (401): показываем вход, данные предыдущего пользователя убираем.
  function sessionLost(message) {
    user = null;
    myRequestsEl.innerHTML = "";
    allRequestsEl.innerHTML = "";
    showAuthTab("login");
    renderAccount();
    showNote(loginStatusEl, message || "Сеанс закончился. Войдите снова.", "error");
  }

  function afterLogin() {
    showNote(accountStatusEl, "Вы вошли.", "ok");
    renderAccount();
    loadRequests();
  }

  function formatDate(value) {
    var date = new Date(value);
    if (isNaN(date.getTime())) {
      return "";
    }
    return date.toLocaleString("ru-RU", {
      day: "2-digit",
      month: "2-digit",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit"
    });
  }

  function addStatusRow(list, status) {
    var row = document.createElement("div");
    row.className = "draft-row";

    var term = document.createElement("dt");
    term.textContent = "Статус";

    var desc = document.createElement("dd");
    desc.appendChild(element("span", "badge " + (STATUS_CLASSES[status] || ""), status));

    row.appendChild(term);
    row.appendChild(desc);
    list.appendChild(row);
  }

  // Все данные заявок выводятся только через textContent.
  function renderRequests(container, list, isOperator) {
    container.innerHTML = "";

    if (list.length === 0) {
      container.appendChild(element("p", "draft-empty",
        isOperator ? "Заявок пока нет." : "Заявок пока нет. Соберите черновик и нажмите «Отправить в мастерскую»."));
      return;
    }

    var items = document.createElement("ul");
    items.className = "request-list";

    list.forEach(function (item) {
      var card = document.createElement("li");
      card.className = "request";
      card.id = "request-" + item.id;

      var title = element("p", "request-title", "Заявка №" + item.id);
      title.appendChild(element("span", "request-date", formatDate(item.createdAt)));
      card.appendChild(title);

      var rows = document.createElement("dl");
      rows.className = "draft-list";
      if (isOperator) {
        addRow(rows, "Клиент", item.login);
      }
      addRow(rows, "Услуга", item.serviceName);
      addRow(rows, "Цена за работу", formatPrice(item.price));
      addRow(rows, "Контакт", item.contact);
      addStatusRow(rows, item.status);
      card.appendChild(rows);

      if (isOperator) {
        var controls = document.createElement("div");
        controls.className = "request-controls";

        var select = document.createElement("select");
        select.setAttribute("aria-label", "Новый статус заявки №" + item.id);
        var placeholder = element("option", "", "— выбрать —");
        placeholder.value = "";
        select.appendChild(placeholder);
        OPERATOR_STATUSES.forEach(function (status) {
          select.appendChild(element("option", "", status));
        });
        if (OPERATOR_STATUSES.indexOf(item.status) !== -1) {
          select.value = item.status;
        }
        controls.appendChild(select);

        var save = element("button", "btn btn-secondary", "Сохранить статус");
        save.type = "button";
        save.addEventListener("click", function () {
          changeStatus(item.id, select.value, save);
        });
        controls.appendChild(save);

        card.appendChild(controls);
      }

      items.appendChild(card);
    });

    container.appendChild(items);
  }

  function loadRequests() {
    if (user === null) {
      return;
    }

    var isOperator = user.role === "operator";
    var container = isOperator ? allRequestsEl : myRequestsEl;
    var statusLine = isOperator ? allRequestsStatusEl : myRequestsStatusEl;

    api("GET", "/api/requests", null, function (error, data, code) {
      if (code === 200) {
        renderRequests(container, data.requests, isOperator);
        return;
      }
      if (code === 401) {
        sessionLost();
        return;
      }
      showNote(statusLine, problemText(error, data), "error");
    });
  }

  function changeStatus(id, newStatus, button) {
    if (button.disabled) {
      return;
    }
    if (newStatus === "") {
      showNote(allRequestsStatusEl, "Выберите статус заявки и нажмите «Сохранить статус».", "error");
      return;
    }

    setBusy(button, true);
    api("POST", "/api/requests/" + id + "/status", { status: newStatus }, function (error, data, code) {
      setBusy(button, false);

      if (code === 200) {
        showNote(allRequestsStatusEl, "Статус заявки №" + id + " — «" + data.request.status + "».", "ok");
        loadRequests();
        return;
      }
      if (code === 401) {
        sessionLost();
        return;
      }
      showNote(allRequestsStatusEl, problemText(error, data), "error");
    });
  }

  loginTab.addEventListener("click", function () {
    showAuthTab("login");
    showNote(registerStatusEl, "");
  });

  registerTab.addEventListener("click", function () {
    showAuthTab("register");
    showNote(loginStatusEl, "");
  });

  loginForm.addEventListener("submit", function (event) {
    event.preventDefault();
    if (loginButton.disabled) {
      return;
    }

    var login = loginEl.value.trim();
    var password = loginPasswordEl.value;

    if (login === "" || password === "") {
      showNote(loginStatusEl, "Введите логин и пароль.", "error");
      return;
    }

    showNote(loginStatusEl, "Выполняем вход…");
    setBusy(loginButton, true);

    api("POST", "/api/login", { login: login, password: password }, function (error, data, code) {
      setBusy(loginButton, false);
      loginPasswordEl.value = "";

      if (code === 200) {
        user = data.user;
        showNote(loginStatusEl, "");
        afterLogin();
        return;
      }
      showNote(loginStatusEl, problemText(error, data), "error");
    });
  });

  function registerProblem(login, password, repeat) {
    if (!LOGIN_PATTERN.test(login)) {
      return "Логин — 3–20 символов: латинские буквы, цифры, «_» и «-».";
    }
    if (login.toLowerCase() === "operator") {
      return "Логин operator зарезервирован для оператора.";
    }
    if (password.length < 6) {
      return "Пароль — не меньше 6 символов.";
    }
    if (password !== repeat) {
      return "Пароли не совпадают.";
    }
    return "";
  }

  registerForm.addEventListener("submit", function (event) {
    event.preventDefault();
    if (registerButton.disabled) {
      return;
    }

    var login = registerLoginEl.value.trim();
    var password = registerPasswordEl.value;
    var message = registerProblem(login, password, registerRepeatEl.value);

    if (message) {
      showNote(registerStatusEl, message, "error");
      return;
    }

    showNote(registerStatusEl, "Регистрируем…");
    setBusy(registerButton, true);

    api("POST", "/api/register", { login: login, password: password }, function (error, data, code) {
      setBusy(registerButton, false);
      registerPasswordEl.value = "";
      registerRepeatEl.value = "";

      if (code === 200) {
        user = data.user;
        registerForm.reset();
        showNote(registerStatusEl, "");
        afterLogin();
        return;
      }
      showNote(registerStatusEl, problemText(error, data), "error");
    });
  });

  logoutButton.addEventListener("click", function () {
    if (logoutButton.disabled) {
      return;
    }

    setBusy(logoutButton, true);

    api("POST", "/api/logout", {}, function (error) {
      setBusy(logoutButton, false);
      user = null;
      myRequestsEl.innerHTML = "";
      allRequestsEl.innerHTML = "";
      showNote(accountStatusEl, "");
      showNote(loginStatusEl, error ? error.message : "");
      showAuthTab("login");
      renderAccount();
    });
  });

  passwordForm.addEventListener("submit", function (event) {
    event.preventDefault();
    if (passwordButton.disabled) {
      return;
    }

    var oldPassword = oldPasswordEl.value;
    var newPassword = newPasswordEl.value;

    var message = "";
    if (oldPassword === "") {
      message = "Введите текущий пароль.";
    } else if (newPassword.length < 6) {
      message = "Новый пароль — не меньше 6 символов.";
    } else if (newPassword !== newPasswordRepeatEl.value) {
      message = "Пароли не совпадают.";
    }

    if (message) {
      showNote(passwordStatusEl, message, "error");
      return;
    }

    showNote(passwordStatusEl, "Сохраняем…");
    setBusy(passwordButton, true);

    api("POST", "/api/password", { oldPassword: oldPassword, newPassword: newPassword }, function (error, data, code) {
      setBusy(passwordButton, false);
      passwordForm.reset();

      if (code === 200) {
        showNote(passwordStatusEl, "Пароль изменён.", "ok");
        return;
      }
      if (code === 401 && data && data.error === "Нужно войти.") {
        sessionLost();
        return;
      }
      showNote(passwordStatusEl, problemText(error, data), "error");
    });
  });

  refreshMyButton.addEventListener("click", loadRequests);
  refreshAllButton.addEventListener("click", loadRequests);

  sendButton.addEventListener("click", function () {
    if (sendButton.disabled || draft === null) {
      return;
    }

    if (!serverOn) {
      showNote(sendStatusEl, "Отправка работает, когда портал открыт через «Запустить.cmd».", "error");
      return;
    }

    if (user === null) {
      showNote(sendStatusEl, "Чтобы отправить заявку, войдите или зарегистрируйтесь.", "error");
      showAuthTab("login");
      loginEl.focus();
      return;
    }

    showNote(sendStatusEl, "Отправляем…");
    setBusy(sendButton, true);

    api("POST", "/api/requests", { service: draft.key, contact: draft.contact }, function (error, data, code) {
      setBusy(sendButton, false);

      if (code === 201) {
        draft = null;
        renderDraft();
        showNote(sendStatusEl, "Заявка отправлена — она в блоке «Мои заявки».", "ok");
        loadRequests();
        return;
      }
      if (code === 401) {
        sessionLost();
        return;
      }
      showNote(sendStatusEl, problemText(error, data), "error");
    });
  });

  // При открытии страницы сначала спрашиваем сервер, выполнен ли вход.
  // 200 — сеанс восстанавливается; 401 — показываем вход; нет ответа — сервер не запущен.
  function initAccount() {
    if (!serverOn) {
      renderAccount();
      return;
    }

    api("GET", "/api/me", null, function (error, data, code) {
      if (code === 200) {
        user = data.user;
      } else if (code !== 401) {
        serverOn = false;
      }
      renderAccount();
      if (user !== null) {
        loadRequests();
      }
    });
  }

  showPrice();
  renderDraft();
  showAuthTab("login");
  initAccount();
})();
