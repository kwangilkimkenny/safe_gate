// Shared chart styling for the "Checkpoint" palette (paper-white sheet).
// Categorical colours are ink-blue, deep teal, ochre and plum: all clear 3:1
// against the sheet and separable under deuteranopia/protanopia. Action
// series reuse the signal hexes so they read the same as the stamped tickets.
export const CAT = ["#1E4D8C", "#0E7C7B", "#A86B12", "#7A4E9A"];
export const SINGLE = "#1E4D8C";
export const AXIS = { stroke: "#8C877A", fontSize: 12, tick: { fill: "#4B4840" } };
export const GRID = { stroke: "#D9D4C8", strokeDasharray: "2 3", vertical: false } as const;
export const TOOLTIP_STYLE = {
  contentStyle: {
    borderRadius: 2,
    border: "1.5px solid #16181D",
    background: "#FBFAF6",
    color: "#16181D",
    boxShadow: "none",
    fontSize: 13,
    fontFamily: "inherit",
  },
  cursor: { fill: "rgba(22,24,29,.06)" },
};
