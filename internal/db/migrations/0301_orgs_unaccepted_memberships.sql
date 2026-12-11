-- A membership becomes Accepted only when its user accepts the invitation.
-- Earlier versions accepted existing accounts at invite time when mail was
-- off (as vaultwarden does), so an Accepted row may stand for an invitation
-- its user never saw, whose organization policies nevertheless applied to
-- them. Which rows came that way is not recorded, so every Accepted row,
-- and every revoked row that was Accepted, goes back to Invited: its user
-- accepts again through the invitation link before an admin can confirm.
-- Confirmed memberships are untouched (their users see them and can leave).
UPDATE users_organizations SET status = 0 WHERE status = 1;
UPDATE users_organizations SET status_before_revoke = 0 WHERE status = -1 AND status_before_revoke = 1;
