-- Emergency-access invitations no longer write invitation rows and never open
-- registration. Rows of origin 'emergency' written by older versions are not
-- read by anything any more: remove them.
DELETE FROM invitations WHERE origin = 'emergency';
