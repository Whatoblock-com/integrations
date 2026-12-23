"use strict";

require(["jquery", "splunkjs/mvc", "splunkjs/mvc/simplexml/ready!"], function ($, mvc) {
    var APP = "TA-whatoblock";
    var NAMESPACE = { owner: "nobody", app: APP, sharing: "app" };
    var REALM = "whatoblock";
    var NAME = "api_key";
    var KEY = /^[\x21-\x7e]{1,256}$/;
    var service = mvc.createService(NAMESPACE);

    function show(text, ok) {
        $("#wtb-result").text(text).toggleClass("wtb-ok", ok === true).toggleClass("wtb-failed", ok === false);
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

    function describe(err) {
        var status = err && err.status ? " (HTTP " + err.status + ")" : "";
        return "Splunk refused the request" + status + ". Saving the key needs the admin or sc_admin role.";
    }

    function check() {
        show("Saved. Testing the key...");
        service.oneshotSearch("| whatoblockcheck", { output_mode: "json" }, function (err, results) {
            if (err) {
                show("Saved. The test search did not run" + (err.status ? " (HTTP " + err.status + ")" : "") + ".", false);
                return;
            }
            var rows = (results && results.results) || [];
            var fields = (results && results.fields) || [];
            if (!rows.length) {
                show("Saved. The test search gave no answer.", false);
                return;
            }
            var row = rows[0];
            if (Array.isArray(row)) {
                var named = {};
                fields.forEach(function (field, i) { named[field.name || field] = row[i]; });
                row = named;
            }
            var ok = row.wtb_status === "ok";
            var text = ok ? "Saved. The API key works." : "Saved, but the test failed: " + row.wtb_status + ". " + (row.wtb_message || "");
            if (ok && row.wtb_allowance_left !== undefined) {
                text += " Lookups left today: " + row.wtb_allowance_left + ".";
            }
            show(text, ok);
        });
    }

    function configured() {
        service.post("configs/conf-app/install", { is_configured: "1" }, function () {
            service.post("apps/local/" + APP + "/_reload", {}, function () {
                check();
            });
        });
    }

    stored(function (err, collection, existing) {
        if (err) {
            $("#wtb-state").text("The stored key could not be read: " + describe(err));
            return;
        }
        $("#wtb-state").text(existing ? "A key is stored. Enter a new one to replace it." : "No key is stored yet.");
    });

    $("#wtb-form").on("submit", function (event) {
        event.preventDefault();
        var key = $.trim($("#wtb-key").val());
        if (!KEY.test(key)) {
            show("This does not look like an API key. Copy it again from your whatoblock profile.", false);
            return;
        }
        $("#wtb-save").prop("disabled", true);
        show("Saving...");
        stored(function (err, collection, existing) {
            function done(saveErr) {
                $("#wtb-save").prop("disabled", false);
                $("#wtb-key").val("");
                if (saveErr) {
                    show("The key was not saved. " + describe(saveErr), false);
                    return;
                }
                $("#wtb-state").text("A key is stored. Enter a new one to replace it.");
                configured();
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
});
