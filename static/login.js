/* 登录页逻辑 */
(function () {
  'use strict';

  var form = document.getElementById('loginForm');
  var uEl = document.getElementById('loginUser');
  var pEl = document.getElementById('loginPass');
  var msg = document.getElementById('loginMsg');
  var btn = document.getElementById('btnLogin');
  var eye = document.getElementById('btnEye');

  function say(text, ok) {
    msg.textContent = text || '';
    msg.className = 'login-msg' + (ok ? ' ok' : '');
  }

  // 若已登录，直接进主页
  fetch('/api/auth/me', { credentials: 'same-origin', cache: 'no-store' })
    .then(function (r) { return r.ok ? r.json() : null; })
    .then(function (d) {
      if (d && d.ok) location.replace('/');
    })
    .catch(function () {});

  var t = new Date();
  document.getElementById('loginTime').textContent =
    t.getFullYear() + '-' + ('0' + (t.getMonth() + 1)).slice(-2) + '-' +
    ('0' + t.getDate()).slice(-2);

  eye.addEventListener('click', function () {
    var show = pEl.type === 'password';
    pEl.type = show ? 'text' : 'password';
    eye.textContent = show ? '隐藏' : '显示';
  });

  form.addEventListener('submit', function (ev) {
    ev.preventDefault();
    var user = uEl.value.trim();
    var pwd = pEl.value;
    if (!user) { say('请输入账号'); uEl.focus(); return; }
    if (!pwd) { say('请输入密码'); pEl.focus(); return; }

    btn.disabled = true;
    btn.textContent = '登录中…';
    say('');

    fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'same-origin',
      cache: 'no-store',
      body: JSON.stringify({ user: user, password: pwd })
    })
      .then(function (r) {
        return r.json().catch(function () { return { ok: false, error: 'HTTP ' + r.status }; })
          .then(function (d) { return { status: r.status, body: d }; });
      })
      .then(function (res) {
        if (res.body && res.body.ok) {
          say('登录成功，正在进入…', true);
          location.replace('/');
          return;
        }
        say((res.body && res.body.error) || '登录失败');
        pEl.value = '';
        pEl.focus();
        btn.disabled = false;
        btn.textContent = '登 录';
      })
      .catch(function (e) {
        say('网络错误：' + e.message);
        btn.disabled = false;
        btn.textContent = '登 录';
      });
  });

  uEl.focus();
})();
