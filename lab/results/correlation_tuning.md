# Correlation: choosing the settings (P4.8)

Development campaigns, seeds 1 to 5, the same streams for every setting. BCubed F1, mean over seeds. **Event-level lab only**; the author wrote the campaigns, the rules and the engine.
One setting is changed at a time from 72 h and 2 shared weak entities (the row for 72 h). Selected by the mean over all columns.

| Setting | normal load, fast | normal load, normal | normal load, low-and-slow | shared addresses, fast | shared addresses, normal | shared addresses, low-and-slow | crowded, fast | crowded, normal | crowded, low-and-slow | C7, fast | C7, normal | Mean | Incidents mixing attacks |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| window 6 h | 0.745 | 0.784 | 0.804 | 0.699 | 0.743 | 0.785 | 0.714 | 0.731 | 0.762 | 0.633 | 0.633 | **0.7304** | 16 |
| window 24 h | 0.745 | 0.756 | 0.825 | 0.699 | 0.717 | 0.802 | 0.714 | 0.725 | 0.780 | 0.633 | 0.633 | **0.7299** | 22 |
| window 48 h | 0.745 | 0.756 | 0.873 | 0.699 | 0.717 | 0.827 | 0.714 | 0.721 | 0.821 | 0.633 | 0.633 | **0.7399** | 23 |
| window 72 h | 0.745 | 0.756 | 0.879 | 0.699 | 0.717 | 0.823 | 0.714 | 0.721 | 0.822 | 0.633 | 0.633 | **0.7403** | 24 |
| window 120 h | 0.745 | 0.756 | 0.879 | 0.699 | 0.717 | 0.808 | 0.714 | 0.721 | 0.822 | 0.633 | 0.633 | **0.7389** | 24 |
| window 168 h | 0.745 | 0.756 | 0.879 | 0.699 | 0.717 | 0.808 | 0.714 | 0.721 | 0.822 | 0.633 | 0.633 | **0.7389** | 24 |
| merge at 1 shared weak entities | 0.768 | 0.823 | 0.871 | 0.702 | 0.824 | 0.821 | 0.563 | 0.652 | 0.825 | 0.633 | 0.633 | **0.7378** | 55 |
| merge at 3 shared weak entities | 0.722 | 0.719 | 0.873 | 0.679 | 0.681 | 0.818 | 0.687 | 0.690 | 0.822 | 0.633 | 0.633 | **0.7234** | 19 |
| merge at 5 shared weak entities | 0.696 | 0.698 | 0.873 | 0.650 | 0.657 | 0.818 | 0.701 | 0.704 | 0.822 | 0.633 | 0.633 | **0.7168** | 11 |
