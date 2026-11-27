# iCloud+ subscription monitor

`tools/icloudsubscription` is a read-only monitor for an existing iCloud+ Store session. It calls only the subscription list and detail endpoints. It never purchases, changes a plan, cancels a subscription, or updates payment settings.

The Store session is bound to the physical Store GUID that created it. Create the session on the same computer with the existing `icloudpurchase` workflow, then retain the resulting private session file outside Git. Apple may require a fresh device verification when that session expires; this is expected and must be completed manually before monitoring resumes.

Example scheduled command:

```powershell
go run ./tools/icloudsubscription `
  -account 'owner@example.com' `
  -dsid '123456789' `
  -session 'D:\private\icloud-store-owner.json' `
  -state 'D:\private\icloud-subscription-state.json' `
  -webhook 'https://alerts.example.com/icloud' `
  -warning-days '14,7,3,1,0'
```

With its default configuration, a webhook is sent only when automatic renewal is disabled and the recorded expiry date is inside an alert threshold. Use `-alert-auto-renew` to also receive reminders before normal automatic renewals. Webhook requests contain only the account email, plan fields, renewal/expiry timestamps, and alert reason. They never contain credentials, cookies, OTPs, purchase URLs, or mail data.

Apple does not guarantee that every storefront response includes an explicit next-charge or expiry field. When no date is returned, the command reports the active plan and renewal flag but intentionally emits no fabricated date or expiry alert.
