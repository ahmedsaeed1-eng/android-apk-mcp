package org.mcp.demo;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

public final class AboutActivity extends Activity {
    @Override
    public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        TextView text = new TextView(this);
        int inset = Math.round(24 * getResources().getDisplayMetrics().density);
        text.setPadding(inset, inset * 2, inset, inset);
        text.setTextSize(20);
        text.setText("MCP Demo 2.0\nAn original Android package for local analysis.");
        setContentView(text);
    }
}
