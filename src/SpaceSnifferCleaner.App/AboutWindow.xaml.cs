using System.Windows;
using SpaceSnifferCleaner.App.Themes;

namespace SpaceSnifferCleaner.App;

public partial class AboutWindow : Window
{
    public AboutWindow(string versionText, bool isReadOnlyDiagnosticBuild, string safetyNoticeText)
    {
        ThemeManager.EnsureWindowThemed(this);
        InitializeComponent();

        VersionText.Text = versionText;
        ReadOnlyBadge.Visibility = isReadOnlyDiagnosticBuild ? Visibility.Visible : Visibility.Collapsed;
        NoticeText.Text = safetyNoticeText;
        Loaded += (_, _) => CloseButton.Focus();
    }

    private void CloseButton_Click(object sender, RoutedEventArgs e)
    {
        Close();
    }
}
