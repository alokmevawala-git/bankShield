# 8 Conclusion

## 8.1 Answers

**RQ1: does correlation reduce the analyst's work without losing attacks?** It reduces the number of items: at normal load and speed, <!--=load.normal.alerts-->107.1<!--/--> alerts became <!--=load.normal.incidents-->12.1<!--/--> incidents. But general correlation by shared entities was not better than grouping by source address (<!--=rq1-->-0.2<!--/--> points, p <!--=rq1.p-->0.834<!--/-->). It helped when attackers changed addresses. A second version with knowledge about banking was clearly better on six new attacks (<!--=v2.new.v1-->+27.2<!--/--> and <!--=v2.new.ip-->+36.9<!--/--> points, corrected p <!--=v2.new.v1.p-->0.008<!--/-->), which the same author had written.

**RQ2: does accumulated risk find slow attacks?** Yes, in the lab: <!--=rq2.alerts-->+17.5<!--/--> points more attacks than alerts alone, and <!--=slow.risk-->96.9%<!--/--> instead of <!--=slow.alerts-->58.3%<!--/--> of the slow ones. A simple count of the same weak signals comes close. An attacker who knows all limits still escapes often.

**RQ3** was optional and was not done.

On data by other people, the grouping with machines beat the planned comparison method on six recorded attacks (F1 <!--=ads.ours-->68.7%<!--/--> against <!--=ads.machine-->49.7%<!--/-->, p <!--=ads.p-->0.031<!--/-->), but not clearly a simple method that also sets routine alerts apart (<!--=ads.time-->59.8%<!--/-->). Ordering alerts by risk gave an AUROC of <!--=auroc.ours-->98.9%<!--/--> against <!--=auroc.published-->89.0%<!--/--> for a published method, which is not statistically significant (p <!--=auroc.p-->0.094<!--/-->).

## 8.2 What was learned

1. **Record weak signals.** This single decision brought more than all refinements of the score.
2. **Knowledge of the domain beats general machinery.** The usual address of a customer, the role of a collecting account and the path of the money helped. The order of tactics did not.
3. **Set routine apart.** On noisy network data, a rule that fires all day is the main problem, and one simple rule solves much of it.
4. **Compare with something simple.** Without grouping by address, a count and "routine alerts last", three results of this thesis would look much better than they are.
5. **Own test data flatters.** The distance between <!--=test.author-->96.2%<!--/--> and <!--=test.public-->61.8%<!--/--> on own and public texts shows by how much.

## 8.3 Future work

- Attacks for version 2 written by somebody else, and a false alarm test for the changed SQL rule on new data.
- The comparison with the OWASP Core Rule Set (RQ3).
- A study with analysts: do they decide faster and better with an attack chain than with a list?
- A profile for each customer instead of fixed limits, and account types, so that a school is not taken for a mule.
- Several server processes, encrypted connections, and the signature file on a second machine.
