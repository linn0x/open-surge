--------------------------- MODULE SmartRecovery ---------------------------
EXTENDS Naturals
\* One member, one site, 30-second units. Revision checks live in SmartAffinity.
VARIABLES failures, cooldown, site, age, event, prior
vars == <<failures, cooldown, site, age, event, prior>>
Init == /\ failures = 0 /\ cooldown = 0 /\ site = 0 /\ age = 0
        /\ event = "initial" /\ prior = 0
Fail(local) ==
  /\ failures' = IF age > 20 THEN 1 ELSE IF failures < 5 THEN failures+1 ELSE 5
  /\ cooldown' = IF failures'=5 THEN 10 ELSE 2^(failures'-1)
  /\ site' = IF local THEN 10 ELSE site
  /\ event' = "fail" /\ prior' = site /\ age' = 0
Recover(local) ==
  /\ failures' = 0 /\ cooldown' = 0 /\ age' = 0
  /\ event' = IF local THEN "site" ELSE "probe"
  /\ prior' = site /\ site' = IF local THEN 0 ELSE site
Tick ==
  /\ age < 21 /\ age' = age+1
  /\ cooldown' = IF cooldown > 0 THEN cooldown-1 ELSE 0
  /\ site' = IF site > 0 THEN site-1 ELSE 0
  /\ event' = "tick" /\ prior' = site /\ UNCHANGED failures
Next == Tick \/ (\E local \in BOOLEAN : Fail(local) \/ Recover(local))
Spec == Init /\ [][Next]_vars
Bounded == failures \in 0..5 /\ cooldown \in 0..10 /\ site \in 0..10
Backoff == event="fail" => cooldown = <<1,2,4,8,10>>[failures]
Recovered == event \in {"site","probe"} => cooldown=0 /\ failures=0
Isolated == event="probe" => site=prior
Expires == age >= 10 => cooldown=0 /\ site=0
=============================================================================
