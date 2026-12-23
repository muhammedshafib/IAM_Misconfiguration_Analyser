export default function StatCard({
    title,
    value,
    icon: Icon,
    tone = "blue",
    description,
}) {
    return (
        <div className="stat-card">
            <div className="stat-card-top">
                <span>{title}</span>

                <div className={`stat-icon ${tone}`}>
                    <Icon size={19} />
                </div>
            </div>

            <div className="stat-value">{value ?? 0}</div>

            <div className="stat-description">
                {description}
            </div>
        </div>
    );
}