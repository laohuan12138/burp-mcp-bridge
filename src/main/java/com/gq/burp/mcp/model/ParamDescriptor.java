package com.gq.burp.mcp.model;

import java.util.LinkedHashSet;
import java.util.Set;

public class ParamDescriptor
{
    private final String name;
    private final String location;
    private final String valueType;
    private final boolean sensitive;
    private final Set<String> examples = new LinkedHashSet<>();

    public ParamDescriptor(String name, String location, String valueType, boolean sensitive)
    {
        this.name = name;
        this.location = location;
        this.valueType = valueType;
        this.sensitive = sensitive;
    }

    public String getName() { return name; }
    public String getLocation() { return location; }
    public String getValueType() { return valueType; }
    public boolean isSensitive() { return sensitive; }
    public Set<String> getExamples() { return examples; }
}

