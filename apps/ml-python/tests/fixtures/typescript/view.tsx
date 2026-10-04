export const Badge = (props: { label?: string }) => {
  if (!props.label) {
    return null;
  }
  return <span className="badge">{props.label}</span>;
};
