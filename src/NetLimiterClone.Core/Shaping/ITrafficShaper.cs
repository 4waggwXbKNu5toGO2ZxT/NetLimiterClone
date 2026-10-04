using NetLimiterClone.Core.Models;

namespace NetLimiterClone.Core.Shaping;

/// <summary>
/// Accounting-only "shaper": no kernel enforcement, just token-bucket verdicts.
/// Real enforcement lives in <see cref="WinDivertShaper"/>.
/// </summary>
public sealed class NullShaper : IDisposable
{
    private readonly TrafficRuleEngine _engine;
    public NullShaper(TrafficRuleEngine engine) => _engine = engine;
    public void Dispose() { }
}
