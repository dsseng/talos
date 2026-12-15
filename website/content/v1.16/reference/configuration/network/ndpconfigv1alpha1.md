---
description: |
    NDPConfigV1Alpha1 is a config document to configure handling of IPv6 Router Advertisements (NDP) on a network link.

    By default, Router Advertisements are handled on physical links which have no explicit IPv6 configuration
    (no DHCPv6 and no static IPv6 addresses): DNS servers advertised via RDNSS are used,
    and DHCPv6 is started when routers set the Managed flag.

    examples:
      - value: exampleNDPConfigV1Alpha1()
    alias: NDPConfig
    schemaRoot: true
    schemaMeta: v1alpha1/NDPConfig
title: NDPConfigV1Alpha1
---

<!-- markdownlint-disable -->










| Field | Type | Description | Value(s) |
|-------|------|-------------|----------|
|`name` |string |Name of the link (interface). <details><summary>Show example(s)</summary>{{< highlight yaml >}}
name: enp0s2
{{< /highlight >}}</details> | |
|`enabled` |bool |Enable or disable handling of Router Advertisements on the link.<br><br>If not set, Router Advertisements are handled only if the link is physical and has no explicit IPv6 configuration.<br>Setting it to true handles them even on links with explicit IPv6 configuration.  | |






