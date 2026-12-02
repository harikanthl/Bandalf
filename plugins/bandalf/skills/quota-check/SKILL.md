---
name: quota-check
description: Will the internet plan last the billing cycle? Uses Bandalf's usage and forecast. Use for questions about data caps, running out of data or which device is using the most.
---

Answer whether the person's data plan will last, using the `bandalf` MCP tools.

1. `quota_status`: used, cap, days left, forecast.
2. If the forecast passes the cap (or the plan is over 70% used), `get_usage` for this cycle by device and
   `usage_series` for the last 3 days to find what's driving it.

Reply in three lines or fewer: will it last (yes/no and the date it would run out), the main reason, and one
practical step (for example, lower the streaming quality on the busiest TV). Sizes in GB with one decimal.
