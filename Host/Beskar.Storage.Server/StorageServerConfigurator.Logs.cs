namespace Beskar.Storage.Server;

internal static partial class StorageServerConfigurator
{
   [LoggerMessage(EventId = 1001, Level = LogLevel.Warning, Message = "Beskar.Storage.Server is running with default development secrets; override Storage:PresignSecretHex and Storage:WebHost:S3Gateway credentials in production.")]
   public static partial void LogDefaultDevSecretsWarning(ILogger logger);

   [LoggerMessage(EventId = 1002, Level = LogLevel.Information, Message = "Beskar.Storage.Server mounted with BasePath='{BasePath}', Stores={StoreCount}, Api={ApiEnabled}, Media={MediaEnabled}, StaticAssets={StaticAssetsEnabled}, S3={S3Enabled}.")]
   public static partial void LogServerStarted(ILogger logger, string basePath, int storeCount, bool apiEnabled, bool mediaEnabled, bool staticAssetsEnabled, bool s3Enabled);
}
