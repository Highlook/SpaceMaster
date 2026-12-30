using System.Globalization;
using System.Windows.Data;
using SpaceSnifferCleaner.Core.Models;

namespace SpaceSnifferCleaner.App;

public sealed class ManualCheckStatusLabelConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        return value switch
        {
            ManualCheckStatus.Unchecked => "未检查",
            ManualCheckStatus.Normal => "正常",
            ManualCheckStatus.Abnormal => "异常",
            _ => value?.ToString() ?? string.Empty
        };
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
    {
        return value?.ToString() switch
        {
            "未检查" => ManualCheckStatus.Unchecked,
            "正常" => ManualCheckStatus.Normal,
            "异常" => ManualCheckStatus.Abnormal,
            _ => Binding.DoNothing
        };
    }
}
