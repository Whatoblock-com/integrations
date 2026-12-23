"use strict";

// Setup page of the whatoblock IP Intelligence App: stores the API key in storage/passwords
// (realm whatoblock, user name api_key), tests it with | whatoblockcheck and shows the result.
// The key is only read from the input to send it to splunkd, and the input is cleared afterwards.
require(["jquery", "splunkjs/mvc", "splunkjs/mvc/simplexml/ready!"], function ($, mvc) {
    var APP = "TA-whatoblock";
    var NAMESPACE = { owner: "nobody", app: APP, sharing: "app" };
    var REALM = "whatoblock";
    var NAME = "api_key";
    var KEY = /^[\x21-\x7e]{1,256}$/;
    var service = mvc.createService(NAMESPACE);
    var busy = false;

    // What to do for each failed test, by the status whatoblockcheck reports.
    var ADVICE = {
        "failed 403 forbidden": "Check in your whatoblock profile that the account can use the API.",
        "failed 403 access_denied": "Requests from this search head are refused for now. Try again later.",
        "failed no_api_key": "Save a key above. HTTP 403 means this role lacks list_storage_passwords.",
        "failed network": "Allow outbound HTTPS from the search head to api.whatoblock.com on port 443.",
        "failed tls": "A proxy on the way may replace certificates. Let the search head reach api.whatoblock.com directly.",
        "failed 429 rate_limited": "Too many requests right now. Test again in a minute."
    };

    // Joins two texts as sentences, adding a period only where the first one has none.
    function sentences(first, second) {
        first = $.trim(first || "");
        if (!first || !second) {
            return first || second || "";
        }
        return first + (/[.!?]$/.test(first) ? " " : ". ") + second;
    }

    function result(kind, title, detail) {
        $("#wtb-result")
            .toggleClass("wtb-shown", Boolean(title))
            .toggleClass("wtb-ok", kind === "ok")
            .toggleClass("wtb-failed", kind === "failed");
        $("#wtb-result-title").text(title || "");
        $("#wtb-result-detail").text(detail || "");
    }

    function refused(err) {
        var status = err && err.status ? " (HTTP " + err.status + ")" : "";
        return "Splunk refused the request" + status + ". Saving a key needs the admin or sc_admin role.";
    }

    function setBusy(on) {
        busy = on;
        $("#wtb-save, #wtb-test").prop("disabled", on);
    }

    function stored(callback) {
        var passwords = service.storagePasswords(NAMESPACE);
        passwords.fetch(function (err, collection) {
            if (err) {
                callback(err);
                return;
            }
            callback(null, collection, collection.item(REALM + ":" + NAME + ":", NAMESPACE));
        });
    }

    function showState(existing) {
        $("#wtb-state").text(existing ? "A key is stored. Enter a new one to replace it." : "No key is stored yet.");
    }

    function rowOf(results) {
        var rows = (results && results.results) || [];
        var fields = (results && results.fields) || [];
        var row = rows[0];
        if (Array.isArray(row)) {
            var named = {};
            fields.forEach(function (field, i) { named[field.name || field] = row[i]; });
            row = named;
        }
        return row;
    }

    function check(saved) {
        var prefix = saved ? "Saved. " : "";
        result("", prefix + "Testing the key.", "");
        service.oneshotSearch("| whatoblockcheck", { output_mode: "json" }, function (err, results) {
            setBusy(false);
            if (err) {
                result("failed", prefix + "The test search did not run" + (err.status ? " (HTTP " + err.status + ")." : "."),
                    "Run | whatoblockcheck in Search to see the error.");
                return;
            }
            var row = rowOf(results);
            if (!row) {
                result("failed", prefix + "The test gave no answer.", "Run | whatoblockcheck in Search to see the error.");
                return;
            }
            if (row.wtb_status === "ok") {
                var detail = "";
                if (row.wtb_allowance_left !== undefined) {
                    detail = "Lookups left today: " + row.wtb_allowance_left +
                        (row.wtb_allowance !== undefined ? " of " + row.wtb_allowance : "") + ".";
                    if (row.wtb_allowance_reset) {
                        detail += " The allowance resets at " + row.wtb_allowance_reset.replace("T", " ").replace("Z", " UTC") + ".";
                    }
                }
                result("ok", prefix + "The API key works.", detail);
                return;
            }
            var status = String(row.wtb_status || "failed");
            // whatoblockcheck already says what to do for a refused key.
            var advice = ADVICE[status] || "";
            result("failed", (saved ? "Saved, but the test failed: " : "The test failed: ") + status + ".",
                sentences(row.wtb_message, advice));
        });
    }

    function configured(done) {
        service.post("configs/conf-app/install", { is_configured: "1" }, function () {
            service.post("apps/local/" + APP + "/_reload", {}, function () {
                done();
            });
        });
    }

    stored(function (err, collection, existing) {
        if (err) {
            $("#wtb-state").text("The stored key could not be read. " + refused(err));
            return;
        }
        showState(existing);
    });

    $("#wtb-toggle").on("click", function () {
        var input = $("#wtb-key");
        var show = input.attr("type") === "password";
        input.attr("type", show ? "text" : "password");
        $(this).text(show ? "Hide" : "Show").attr("aria-pressed", show ? "true" : "false");
        input.trigger("focus");
    });

    $("#wtb-test").on("click", function () {
        if (busy) {
            return;
        }
        setBusy(true);
        check(false);
    });

    $("#wtb-form").on("submit", function (event) {
        event.preventDefault();
        if (busy) {
            return;
        }
        var input = $("#wtb-key");
        var key = $.trim(input.val());
        if (!KEY.test(key)) {
            result("failed", "This does not look like an API key.",
                "Copy it again from your whatoblock profile. A key has no spaces or typographic quotes.");
            input.trigger("focus");
            return;
        }
        setBusy(true);
        result("", "Saving.", "");
        stored(function (err, collection, existing) {
            function done(saveErr) {
                input.val("").attr("type", "password");
                $("#wtb-toggle").text("Show").attr("aria-pressed", "false");
                key = null;
                if (saveErr) {
                    setBusy(false);
                    result("failed", "The key was not saved.", refused(saveErr));
                    return;
                }
                showState(true);
                configured(function () { check(true); });
            }
            if (err) {
                done(err);
            } else if (existing) {
                existing.update({ password: key }, done);
            } else {
                collection.create({ name: NAME, realm: REALM, password: key }, done);
            }
        });
    });

    // Example searches: copy to the clipboard, or open them in Search of this Splunk.
    var base = window.location.pathname.split("/app/")[0];
    function wire(name) {
        var text = $("#wtb-example-" + name).text();
        $("#wtb-open-" + name).attr("href", base + "/app/search/search?q=" + encodeURIComponent(text));
        $("#wtb-copy-" + name).on("click", function () {
            var button = $(this);
            function copied(ok) {
                button.text(ok ? "Copied" : "Copy failed");
                $("#wtb-copy-status").text(ok ? "Search copied to the clipboard." : "The search could not be copied.");
                setTimeout(function () { button.text("Copy"); }, 2000);
            }
            if (navigator.clipboard && window.isSecureContext) {
                navigator.clipboard.writeText(text).then(function () { copied(true); }, function () { copied(false); });
                return;
            }
            var area = $("<textarea readonly></textarea>").val(text)
                .css({ position: "fixed", top: "-1000px", opacity: 0 }).appendTo(document.body);
            area[0].select();
            var ok = false;
            try {
                ok = document.execCommand("copy");
            } catch (e) {
                ok = false;
            }
            area.remove();
            copied(ok);
        });
    }
    wire("alert");
    wire("check");
});
