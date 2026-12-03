-- Internal challenge records are backend-only. This policy is already present
-- in some exported baselines, so make the migration safe in both bootstrap paths.
DROP POLICY IF EXISTS "deny client access to trust anchor challenges"
  ON public.ada_trust_anchor_challenges;
CREATE POLICY "deny client access to trust anchor challenges"
ON public.ada_trust_anchor_challenges
FOR ALL
TO anon, authenticated
USING (false)
WITH CHECK (false);
