using Microsoft.UI.Xaml;

namespace NetLimiterClone.WinUI;

public partial class App : Application
{
    public static MainWindow? MainWindow { get; private set; }

    public App()
    {
        InitializeComponent();

        UnhandledException += (_, e) =>
        {
            Host.Log($"UI unhandled: {e.Message}\n{e.Exception}");
        };
        TaskScheduler.UnobservedTaskException += (_, e) =>
        {
            Host.Log("unobserved task: " + e.Exception);
            e.SetObserved();
        };
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
        {
            Host.Log("fatal: " + e.ExceptionObject);
        };
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        MainWindow = new MainWindow();
        MainWindow.Activate();
    }
}
