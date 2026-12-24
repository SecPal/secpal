// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package io.secpal.work;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.widget.Button;
import java.net.URISyntaxException;

// This non-exported debug activity keeps the simulated browser screen in the
// test task. Chrome and Samsung Internet still need a device retest.
public final class AuthorizationTestBrowser extends Activity {
    static final String ACTION_LABEL = "Finish test browser request";
    private static final String CALLBACK = BuildConfig.WORK_HOST + "/work/android/callback";

    @Override
    public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Button button = new Button(this);
        button.setText(ACTION_LABEL);
        button.setOnClickListener(view -> finishRequest());
        setContentView(button);
    }

    private void finishRequest() {
        String state = getIntent().getStringExtra("state");
        if (state == null) {
            finish();
            return;
        }

        String uri = "intent://" + CALLBACK + "?code=synthetic-code&state=" + state
            + "&iss=https%3A%2F%2F" + BuildConfig.WORK_HOST + "%2F"
            + "#Intent;scheme=https;package=" + getPackageName() + ";action=android.intent.action.VIEW;end";
        try {
            // AppAuth removes the browser from the stack after receiving a response.
            // Closing it here can signal cancellation before that response arrives.
            startActivity(Intent.parseUri(uri, Intent.URI_INTENT_SCHEME)
                .addCategory(Intent.CATEGORY_BROWSABLE));
        } catch (URISyntaxException exception) {
            throw new IllegalStateException("Invalid fixture URI", exception);
        }
    }
}
