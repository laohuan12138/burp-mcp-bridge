package com.gq.burp.mcp.ui;

import javax.swing.JComponent;
import javax.swing.JPanel;
import javax.swing.JTabbedPane;
import java.awt.BorderLayout;

public class BurpMcpWorkspacePanel
{
    private final JPanel root;

    public BurpMcpWorkspacePanel(JComponent bridgeComponent, JComponent aiScanComponent)
    {
        this.root = new JPanel(new BorderLayout());
        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Bridge", bridgeComponent);
        tabs.addTab("AI Scan", aiScanComponent);
        root.add(tabs, BorderLayout.CENTER);
    }

    public JComponent uiComponent()
    {
        return root;
    }
}
