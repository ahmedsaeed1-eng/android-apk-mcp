package org.mcp.demo;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

public final class MainActivity extends Activity {
    private int samples;

    @Override
    public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        if (savedInstanceState != null) {
            samples = savedInstanceState.getInt("samples");
        }

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        int inset = Math.round(24 * getResources().getDisplayMetrics().density);
        layout.setPadding(inset, inset * 2, inset, inset);

        TextView heading = new TextView(this);
        heading.setTextSize(26);
        heading.setText("Sample counter");
        layout.addView(heading);

        TextView count = new TextView(this);
        updateCount(count);
        layout.addView(count);

        Button refresh = new Button(this);
        refresh.setText("Add sample");
        refresh.setOnClickListener(view -> {
            samples++;
            updateCount(count);
        });
        layout.addView(refresh);

        Intent about = new Intent().setClassName(this, "org.mcp.demo.AboutActivity");
        if (getPackageManager().resolveActivity(about, 0) != null) {
            Button openAbout = new Button(this);
            openAbout.setText("About this demo");
            openAbout.setOnClickListener(view -> startActivity(about));
            layout.addView(openAbout);
        }
        setContentView(layout);
    }

    @Override
    protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        state.putInt("samples", samples);
    }

    private void updateCount(TextView count) {
        count.setText("Samples collected: " + samples);
    }
}
