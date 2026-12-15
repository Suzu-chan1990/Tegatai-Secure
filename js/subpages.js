/* Tegatai Secure - Hive and API Guard screens. Data and texts from TegataiSub (wp_localize_script). */
(function () {
    'use strict';
    var cfg = window.TegataiSub || { i18n: {} };
    var t = function (key) { return (cfg.i18n && cfg.i18n[key]) || key; };

    function parseJson(text) {
        var start = text.indexOf('{');
        return JSON.parse(start > -1 ? text.substring(start) : text);
    }

    // Sudo actions: reveal a secret or show a newly generated one (never saved)
    function sudo(action, nonceId, field, mode, input, btnRev, btnCop) {
        var pin = window.prompt(t('pinPrompt'));
        if (!pin) return;
        var fd = new FormData();
        fd.append('action', action);
        fd.append('pin', pin);
        fd.append('mode', mode);
        fd.append('security', document.getElementById(nonceId).value);
        fetch(cfg.ajaxUrl, { method: 'POST', body: fd, credentials: 'same-origin' })
            .then(function (res) { return res.text(); })
            .then(parseJson)
            .then(function (data) {
                if (!data.success) {
                    alert(data.data === 'SUDO_NOT_CONFIGURED' ? t('pinMissing') : t('pinInvalid'));
                    return;
                }
                input.value = data.data[field];
                input.type = 'text';
                if (btnCop) btnCop.style.display = 'inline-block';
                if (mode === 'reveal' && btnRev) btnRev.style.display = 'none';
            })
            .catch(function (err) { alert(t('requestFailed') + ' ' + err.message); });
    }

    function copyButton(btnCop, input) {
        if (!btnCop) return;
        btnCop.addEventListener('click', function (e) {
            e.preventDefault();
            if (input.value === '') return;
            var done = function () {
                var orig = btnCop.innerText;
                btnCop.innerText = '✔ ' + t('copied');
                setTimeout(function () { btnCop.innerText = orig; }, 2000);
            };
            navigator.clipboard.writeText(input.value).then(done).catch(function () {
                input.type = 'text'; input.select(); document.execCommand('copy'); input.type = 'password';
                done();
            });
        });
    }

    function wire(prefix, action, nonceId, field) {
        var input = document.getElementById(prefix.input);
        if (!input) return;
        var btnGen = document.getElementById(prefix.gen);
        var btnRev = document.getElementById(prefix.rev);
        var btnCop = document.getElementById(prefix.copy);
        if (btnGen) btnGen.addEventListener('click', function (e) { e.preventDefault(); sudo(action, nonceId, field, 'generate', input, btnRev, btnCop); });
        if (btnRev) btnRev.addEventListener('click', function (e) { e.preventDefault(); sudo(action, nonceId, field, 'reveal', input, btnRev, btnCop); });
        copyButton(btnCop, input);
    }

    document.addEventListener('DOMContentLoaded', function () {
        // --- The Hive ---
        wire({ input: 'hive_secret_key', gen: 'generate_hive_key', rev: 'reveal_hive_key', copy: 'copy_hive_key' }, 'tegatai_sudo_hive', 'tegatai_hive_sudo_nonce', 'key');

        var btnTest = document.getElementById('test_hive_connections');
        var spinner = document.getElementById('test_spinner');
        var results = document.getElementById('test_results');
        if (btnTest && results) {
            btnTest.addEventListener('click', function (e) {
                e.preventDefault();
                if (spinner) spinner.classList.add('is-active');
                results.style.display = 'block';
                results.textContent = t('pinging');
                var fd = new FormData();
                fd.append('action', 'tegatai_hive_test');
                fd.append('security', cfg.hiveTestNonce);
                fetch(cfg.ajaxUrl, { method: 'POST', body: fd, credentials: 'same-origin' })
                    .then(function (res) { return res.text(); })
                    .then(function (text) {
                        try { return parseJson(text.trim()); } catch (err) { throw new Error(text.substring(0, 400)); }
                    })
                    .then(function (data) {
                        if (spinner) spinner.classList.remove('is-active');
                        results.textContent = '';
                        if (!data || !data.success) {
                            var err = document.createElement('span');
                            err.style.color = 'var(--teg-danger)';
                            err.style.fontWeight = '600';
                            err.textContent = '✖ ' + ((data && data.data) ? data.data : t('unknownError'));
                            results.appendChild(err);
                            return;
                        }
                        var head = document.createElement('strong');
                        head.textContent = t('results');
                        results.appendChild(head);
                        var ul = document.createElement('ul');
                        ul.style.margin = '8px 0 0';
                        data.data.forEach(function (item) {
                            var li = document.createElement('li');
                            li.style.color = item.status === 'success' ? 'var(--teg-success)' : 'var(--teg-danger)';
                            li.textContent = (item.status === 'success' ? '✔ ' : '✖ ') + item.url + ' → ' + item.msg;
                            ul.appendChild(li);
                        });
                        results.appendChild(ul);
                    })
                    .catch(function (err) {
                        if (spinner) spinner.classList.remove('is-active');
                        results.textContent = t('connectionError') + ' ' + err.message;
                    });
            });
        }

        // --- API Guard ---
        var modeSelector = document.getElementById('auth_mode_selector');
        if (modeSelector) {
            modeSelector.addEventListener('change', function () {
                document.getElementById('snippet_static').style.display = this.value === 'static' ? 'block' : 'none';
                document.getElementById('snippet_hmac').style.display = this.value === 'hmac' ? 'block' : 'none';
            });
        }
        wire({ input: 'api_secret_gen', gen: 'generate_api_btn', rev: 'reveal_api_btn', copy: 'copy_api_btn' }, 'tegatai_sudo_api', 'tegatai_api_sudo_nonce', 'secret');

        // --- Hive network overview: mask column values (the column stays, its values are replaced
        //     by a red marker; remembered in this browser only) ---
        var table = document.getElementById('teg-hive-overview');
        if (table) {
            var KEY = 'tegatai_hive_hidden_cols';
            var L = {
                hide: table.getAttribute('data-label-hide') || 'Hide',
                show: table.getAttribute('data-label-show') || 'Show',
                hidden: table.getAttribute('data-label-hidden') || 'hidden'
            };
            var load = function () {
                try { return JSON.parse(window.localStorage.getItem(KEY) || '[]') || []; } catch (e) { return []; }
            };
            var save = function (list) {
                try { window.localStorage.setItem(KEY, JSON.stringify(list)); } catch (e) { /* storage unavailable: only for this view */ }
            };
            var hidden = load();
            var apply = function () {
                table.querySelectorAll('tbody td[data-col]').forEach(function (cell) {
                    var masked = hidden.indexOf(cell.getAttribute('data-col')) > -1;
                    // Empty cells (no report yet) stay empty
                    if (masked && !cell.querySelector(':scope > .teg-col-masked') && cell.textContent.trim() === '') return;
                    var mark = cell.querySelector(':scope > .teg-col-masked');
                    if (masked && !mark) {
                        // Move the original content into a hidden wrapper, so "Show" restores it unchanged
                        var keep = document.createElement('span');
                        keep.className = 'teg-col-orig';
                        while (cell.firstChild) keep.appendChild(cell.firstChild);
                        keep.style.display = 'none';
                        mark = document.createElement('span');
                        mark.className = 'teg-col-masked';
                        mark.textContent = L.hidden;
                        cell.appendChild(keep);
                        cell.appendChild(mark);
                    } else if (!masked && mark) {
                        var orig = cell.querySelector(':scope > .teg-col-orig');
                        cell.removeChild(mark);
                        if (orig) {
                            while (orig.firstChild) cell.insertBefore(orig.firstChild, orig);
                            cell.removeChild(orig);
                        }
                    }
                });
                table.querySelectorAll('button.teg-col-toggle').forEach(function (btn) {
                    var on = hidden.indexOf(btn.getAttribute('data-col')) > -1;
                    // Eye icon: open = visible, crossed out = hidden; the label goes to title / aria-label
                    var icon = btn.querySelector('.dashicons');
                    if (icon) {
                        icon.classList.toggle('dashicons-visibility', !on);
                        icon.classList.toggle('dashicons-hidden', on);
                    } else {
                        btn.textContent = on ? L.show : L.hide;
                    }
                    btn.title = on ? L.show : L.hide;
                    btn.classList.toggle('is-hidden', on);
                });
            };
            table.querySelectorAll('button.teg-col-toggle').forEach(function (btn) {
                btn.addEventListener('click', function () {
                    var col = btn.getAttribute('data-col');
                    var i = hidden.indexOf(col);
                    if (i > -1) { hidden.splice(i, 1); } else { hidden.push(col); }
                    save(hidden);
                    apply();
                });
            });
            apply();
        }
    });
})();
