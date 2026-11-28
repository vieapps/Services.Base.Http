#region Related components
using System;
using System.Net;
using System.Linq;
using System.IO;
using System.IO.Compression;
using System.Numerics;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.CookiePolicy;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption;
using Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.ResponseCompression;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using WampSharp.V2.Core.Contracts;
using WampSharp.V2.Realm;
using net.vieapps.Components.Caching;
using net.vieapps.Components.Security;
using net.vieapps.Components.Utility;
#endregion

namespace net.vieapps.Services
{
	public static partial class Global
	{

		#region Properties
		/// <summary>
		/// Gets or sets name of the service
		/// </summary>
		public static string ServiceName { get; set; }

		/// <summary>
		/// Gets or sets identity of the node that runs the service
		/// </summary>
		public static string NodeID
		{
			get => Router.NodeID;
			set => Router.NodeID = value;
		}

		/// <summary>
		/// Gets or sets the caching storage
		/// </summary>
		public static Cache Cache { get; set; }

		/// <summary>
		/// Gets or sets the service provider
		/// </summary>
		public static IServiceProvider ServiceProvider { get; set; }

		/// <summary>
		/// Gets the cancellation token source
		/// </summary>
		public static CancellationTokenSource CancellationTokenSource { get; } = new CancellationTokenSource();

		/// <summary>
		/// Gets the cancellation token
		/// </summary>
		public static CancellationToken CancellationToken => Global.CancellationTokenSource.Token;

		/// <summary>
		/// Gets the current HttpContext object
		/// </summary>
		public static HttpContext CurrentHttpContext
			=> Global.ServiceProvider.GetService<IHttpContextAccessor>().HttpContext;

		/// <summary>
		/// Gets or sets the root path of the app
		/// </summary>
		public static string RootPath { get; set; }

		/// <summary>
		/// Gets the segments of static files
		/// </summary>
		public static HashSet<string> StaticSegments { get; } = (UtilityService.GetAppSetting("Segments:Static", "").Trim().ToLower() + "|statics").ToHashSet('|', true);

		/// <summary>
		/// Gets or sets primary updater (for updating inter-communicate messages of a service)
		/// </summary>
		public static IDisposable PrimaryInterCommunicateMessageUpdater { get; set; }

		/// <summary>
		/// Gets or sets secondary updater (for updating inter-communicate messages of a service)
		/// </summary>
		public static IDisposable SecondaryInterCommunicateMessageUpdater { get; set; }

		/// <summary>
		/// Gets or sets cache updater (for invalidating a cache item)
		/// </summary>
		public static IDisposable CacheUpdater { get; set; }

		static IDisposable GatewayCommunicator { get; set; }
		#endregion

		#region Environment
		/// <summary>
		/// Gets the correlation identity
		/// </summary>
		/// <param name="items"></param>
		/// <returns></returns>
		internal static string GetCorrelationID(IDictionary<object, object> items)
			=> items != null
				? !items.ContainsKey("Correlation-ID")
					? (items["Correlation-ID"] = UtilityService.NewUUID) as string
					: items["Correlation-ID"] as string
				: UtilityService.NewUUID;

		/// <summary>
		/// Gets the correlation identity of this context
		/// </summary>
		/// <param name="context"></param>
		/// <returns></returns>
		public static string GetCorrelationID(this HttpContext context)
		{
			var correlationID = context?.GetParameter("x-original-correlation-id") ?? context?.GetParameter("x-correlation-id");
			if (string.IsNullOrWhiteSpace(correlationID))
				correlationID = Global.GetCorrelationID(context?.Items);
			else
				context?.SetItem("Correlation-ID", correlationID);
			return correlationID;
		}

		/// <summary>
		/// Gets the correlation identity of the current context
		/// </summary>
		/// <returns></returns>
		public static string GetCorrelationID()
			=> Global.GetCorrelationID(Global.CurrentHttpContext?.Items);

		/// <summary>
		/// Gets the stopwatch of current HTTP pipeline context
		/// </summary>
		/// <param name="context"></param>
		/// <returns></returns>
		public static Stopwatch GetStopwatch(this HttpContext context)
			=> context.Items.TryGetValue("PipelineStopwatch", out var value) && value is Stopwatch stopwatch
				? stopwatch
				: null;

		/// <summary>
		/// Gets the execution times of current HTTP pipeline context
		/// </summary>
		/// <param name="context"></param>
		/// <returns></returns>
		public static string GetExecutionTimes(this HttpContext context)
			=> context.GetStopwatch()?.GetElapsedTimes() ?? "";

		/// <summary>
		/// Gets the execution times of current HTTP pipeline context
		/// </summary>
		/// <returns></returns>
		public static string GetExecutionTimes()
			=> Global.GetExecutionTimes(Global.CurrentHttpContext);

		/// <summary>
		/// Updates the 'server-timing' headers
		/// </summary>
		/// <param name="context"></param>
		/// <param name="data">Data to update - format 'metric;dur=;desc='</param>
		public static HttpContext UpdateServerTiming(this HttpContext context, string data, System.Action onCompleted = null)
		{
			if (!string.IsNullOrWhiteSpace(data))
			{
				var serverTiming = context.Items.TryGetValue("Server-Timing", out var srvTiming) && srvTiming is string ? srvTiming as string : "";
				context.SetItem("Server-Timing", serverTiming + (serverTiming != "" ? ", " : "") + data);
			}
			onCompleted?.Invoke();
			return context;
		}

		/// <summary>
		/// Updates the 'server-timing' headers
		/// </summary>
		/// <param name="context"></param>
		/// <param name="metric"></param>
		/// <param name="duration"></param>
		/// <param name="description"></param>
		/// <param name="onCompleted"></param>
		/// <returns></returns>
		public static HttpContext UpdateServerTiming(this HttpContext context, string metric, long duration, string description = null, System.Action onCompleted = null)
			=> context.UpdateServerTiming(metric + (duration > -1 ? $";dur={duration}" : "") + (string.IsNullOrWhiteSpace(description) ? "" : $";desc=\"{description.Replace("\"", "'")}\""), onCompleted);

		/// <summary>
		/// Updates the 'server-timing' headers
		/// </summary>
		/// <param name="context"></param>
		/// <param name="metric"></param>
		/// <param name="duration"></param>
		/// <param name="description"></param>
		/// <param name="onCompleted"></param>
		/// <returns></returns>
		public static HttpContext UpdateServerTiming(this HttpContext context, string metric, int duration, string description = null, System.Action onCompleted = null)
			=> context.UpdateServerTiming(metric, (long)duration, description, onCompleted);

		/// <summary>
		/// Gets the refer url of this request
		/// </summary>
		/// <param name="context"></param>
		/// <returns></returns>
		public static string GetReferUrl(this HttpContext context)
			=> $"{context.GetReferUri() ?? context.GetOriginUri()}";

		/// <summary>
		/// Gets the information of the requested app
		/// </summary>
		/// <param name="header"></param>
		/// <param name="query"></param>
		/// <param name="ipAddress"></param>
		/// <returns></returns>
		public static (string Name, string Platform, string Origin) GetAppInfo(Dictionary<string, string> header, Dictionary<string, string> query, string ipAddress)
		{
			var name = UtilityService.GetAppParameter("x-app-name", header, query, "Generic App");
			var userAgent = UtilityService.GetAppParameter("user-agent", header, query);
			var platform = UtilityService.GetAppParameter("x-app-platform", header, query);
			if (string.IsNullOrWhiteSpace(platform))
			{
				platform = (userAgent ?? "").GetOSInfo();
				platform = (platform.IsEquals("Windows") || platform.IsEquals("macOS") || platform.IsEquals("Linux") || platform.IsEquals("Generic OS") ? "Desktop" : platform) + " PWA";
			}
			var origin = UtilityService.GetAppParameter("origin", header, query) ?? UtilityService.GetAppParameter("referer", header, query);
			if (string.IsNullOrWhiteSpace(origin) || origin.IsStartsWith("file://") || origin.IsStartsWith("http://local"))
				origin = ipAddress;
			return (name, platform, origin);
		}

		/// <summary>
		/// Gets the information of the requested app
		/// </summary>
		/// <param name="context"></param>
		/// <returns></returns>
		public static (string Name, string Platform, string Origin) GetAppInfo(this HttpContext context)
			=> Global.GetAppInfo(context.Request.Headers.ToDictionary(), context.Request.QueryString.ToDictionary(), $"{context.GetRemoteIPAddress()}");

		/// <summary>
		/// Gets the information of the requested app
		/// </summary>
		/// <returns></returns>
		public static (string Name, string Platform, string Origin) GetAppInfo()
			=> Global.GetAppInfo(Global.CurrentHttpContext);

		/// <summary>
		/// Gets the information of the app's OS
		/// </summary>
		/// <param name="userAgent"></param>
		/// <returns></returns>
		public static string GetOSInfo(this string userAgent)
			=> Extensions.GetOSInfo(userAgent ?? "");

		/// <summary>
		/// Gets the information of the app's OS
		/// </summary>
		/// <param name="context"></param>
		/// <returns></returns>
		public static string GetOSInfo(this HttpContext context)
			=> context.GetUserAgent().GetOSInfo();

		/// <summary>
		/// Gets the information of the app's OS
		/// </summary>
		/// <returns></returns>
		public static string GetOSInfo()
			=> Global.GetOSInfo(Global.CurrentHttpContext);

		/// <summary>
		/// Gets the options of forwarded-headers
		/// </summary>
		/// <param name="onCompleted"></param>
		/// <returns></returns>
		public static ForwardedHeadersOptions GetForwardedHeadersOptions(Action<ForwardedHeadersOptions> onCompleted = null)
		{
			var options = new ForwardedHeadersOptions
			{
				ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto
			};

			var forwarded = UtilityService.GetAppSetting("Proxy:X-Forwarded-For");
			if (!string.IsNullOrWhiteSpace(forwarded) && !forwarded.IsEquals("X-Forwarded-For"))
				options.ForwardedForHeaderName = forwarded;

			forwarded = UtilityService.GetAppSetting("Proxy:X-Forwarded-Host");
			if (!string.IsNullOrWhiteSpace(forwarded) && !forwarded.IsEquals("X-Forwarded-Host"))
				options.ForwardedHostHeaderName = forwarded;

			forwarded = UtilityService.GetAppSetting("Proxy:X-Forwarded-Proto");
			if (!string.IsNullOrWhiteSpace(forwarded) && !forwarded.IsEquals("X-Forwarded-Proto"))
				options.ForwardedProtoHeaderName = forwarded;

			var original = UtilityService.GetAppSetting("Proxy:X-Original-For");
			if (!string.IsNullOrWhiteSpace(original) && !original.IsEquals("X-Original-For"))
				options.OriginalForHeaderName = original;

			original = UtilityService.GetAppSetting("Proxy:X-Original-Host");
			if (!string.IsNullOrWhiteSpace(original) && !original.IsEquals("X-Original-Host"))
				options.OriginalHostHeaderName = original;

			original = UtilityService.GetAppSetting("Proxy:X-Original-Proto");
			if (!string.IsNullOrWhiteSpace(original) && !original.IsEquals("X-Original-Proto"))
				options.OriginalProtoHeaderName = original;

			UtilityService.GetAppSetting("Proxy:IPs")?.ToList()?.ForEach(proxyIP =>
			{
				if (proxyIP.Contains('/'))
				{
					var networkInfo = proxyIP.ToList("/");
					if (IPAddress.TryParse(networkInfo[0], out var prefix) && Int32.TryParse(networkInfo[1], out var prefixLength))
#if NETSTANDARD2_0 || NET8_0
						options.KnownNetworks.Add(new Microsoft.AspNetCore.HttpOverrides.IPNetwork(prefix, prefixLength));
#else
						options.KnownIPNetworks.Add(new System.Net.IPNetwork(prefix, prefixLength));
#endif
				}
				else if (IPAddress.TryParse(proxyIP, out var ipAddress))
					options.KnownProxies.Add(ipAddress);
			});
#if NETSTANDARD2_0 || NET8_0
			if (options.KnownNetworks.Count > 0 || options.KnownProxies.Count > 0)
#else
			if (options.KnownIPNetworks.Count > 0 || options.KnownProxies.Count > 0)
#endif
				options.ForwardLimit = null;

			onCompleted?.Invoke(options);
			return options;
		}

		/// <summary>
		/// Gets the state that determines to integrate with IIS while running on Windows
		/// </summary>
		public static bool UseIISIntegration => RuntimeInformation.IsOSPlatform(OSPlatform.Windows) && "true".IsEquals(UtilityService.GetAppSetting("Proxy:UseIISIntegration"));

		/// <summary>
		/// Gets the state that determines to use InProcess hosting model when integrate with IIS while running on Windows
		/// </summary>
		public static bool UseIISInProcess
		{
			get
			{
				if (Global.UseIISIntegration)
				{
					var useIISInProcess = UtilityService.GetAppSetting("Proxy:UseIISInProcess");
					if (string.IsNullOrWhiteSpace(useIISInProcess))
					{
						var fileInfo = new FileInfo(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "web.config"));
						if (fileInfo.Exists)
						{
							var xml = fileInfo.ReadAsXml();
							useIISInProcess = xml.SelectSingleNode("/configuration/location/system.webServer/aspNetCore")?.Attributes["hostingModel"]?.Value;
							useIISInProcess = "InProcess".IsEquals(useIISInProcess).ToString();
						}
					}
					return "true".IsEquals(useIISInProcess);
				}
				return false;
			}
		}

		/// <summary>
		/// Gets the maximum body size of a request in mega-bytes (MB)
		/// </summary>
		public static int MaxRequestBodySize => Int32.TryParse(UtilityService.GetAppSetting("Limits:Body", UtilityService.GetAppSetting("MaxRequestBodySize", "10", null)), out var maxSize) ? maxSize : 10;

		/// <summary>
		/// Prepares the sessions' options
		/// </summary>
		/// <param name="options"></param>
		/// <param name="idleTimeout">The idle time-out (minutes)</param>
		/// <param name="sameSite"></param>
		/// <param name="secure"></param>
		/// <param name="httpOnly"></param>
		/// <param name="cookieName"></param>
		/// <param name="onCompleted"></param>
		public static void PrepareSessionOptions(SessionOptions options, int idleTimeout = 5, SameSiteMode sameSite = SameSiteMode.Lax, CookieSecurePolicy secure = CookieSecurePolicy.Always, HttpOnlyPolicy httpOnly = HttpOnlyPolicy.Always, string cookieName = null, Action<SessionOptions> onCompleted = null)
		{
			options.IdleTimeout = TimeSpan.FromMinutes(idleTimeout > 0 ? idleTimeout : 5);
			options.Cookie.Name = cookieName ?? UtilityService.GetAppSetting("DataProtection:Name:Session", ".VIEApps-Session");
			options.Cookie.IsEssential = true;
			options.Cookie.SameSite = sameSite;
			options.Cookie.SecurePolicy = secure;
			options.Cookie.HttpOnly = httpOnly == HttpOnlyPolicy.Always;
			onCompleted?.Invoke(options);
		}

		/// <summary>
		/// Prepares the multi-part forms' options
		/// </summary>
		/// <param name="options"></param>
		/// <param name="onCompleted"></param>
		public static void PrepareFormOptions(FormOptions options, Action<FormOptions> onCompleted = null)
		{
			options.MultipartBodyLengthLimit = 1024 * 1024 * Global.MaxRequestBodySize;
			onCompleted?.Invoke(options);
		}

		/// <summary>
		/// Prepares the authentications' options
		/// </summary>
		/// <param name="options"></param>
		/// <param name="onCompleted"></param>
		public static void PrepareAuthenticationOptions(AuthenticationOptions options, Action<AuthenticationOptions> onCompleted = null)
		{
			options.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
			onCompleted?.Invoke(options);
		}

		/// <summary>
		/// Prepares the cookie authentications' options
		/// </summary>
		/// <param name="options"></param>
		/// <param name="expires">The expiration (minutes)</param>
		/// <param name="sameSite"></param>
		/// <param name="secure"></param>
		/// <param name="httpOnly"></param>
		/// <param name="cookieName"></param>
		/// <param name="onCompleted"></param>
		public static void PrepareCookieAuthenticationOptions(CookieAuthenticationOptions options, int expires = 0, SameSiteMode sameSite = SameSiteMode.Lax, CookieSecurePolicy secure = CookieSecurePolicy.Always, HttpOnlyPolicy httpOnly = HttpOnlyPolicy.Always, string cookieName = null, Action<CookieAuthenticationOptions> onCompleted = null)
		{
			options.SlidingExpiration = true;
			options.ExpireTimeSpan = TimeSpan.FromMinutes(expires > 0 ? expires : 5);
			options.Cookie.Name = cookieName ?? UtilityService.GetAppSetting("DataProtection:Name:Authentication", ".VIEApps-Auth");
			options.Cookie.IsEssential = true;
			options.Cookie.SameSite = sameSite;
			options.Cookie.SecurePolicy = secure;
			options.Cookie.HttpOnly = httpOnly == HttpOnlyPolicy.Always;
			onCompleted?.Invoke(options);
		}

		/// <summary>
		/// Prepares the cookie policys' options
		/// </summary>
		/// <param name="options"></param>
		/// <param name="sameSite"></param>
		/// <param name="secure"></param>
		/// <param name="httpOnly"></param>
		/// <param name="onCompleted"></param>
		public static void PrepareCookiePolicyOptions(CookiePolicyOptions options, SameSiteMode sameSite = SameSiteMode.Lax, CookieSecurePolicy secure = CookieSecurePolicy.Always, HttpOnlyPolicy httpOnly = HttpOnlyPolicy.Always, Action < CookiePolicyOptions> onCompleted = null)
		{
			options.MinimumSameSitePolicy = sameSite;
			options.Secure = secure;
			options.HttpOnly = httpOnly;
			onCompleted?.Invoke(options);
		}

		/// <summary>
		/// Prepares the data protections' options
		/// </summary>
		/// <param name="dataProtection"></param>
		/// <param name="applicationName">The name of the application</param>
		/// <param name="expies">The expiration (days)</param>
		/// <param name="onCompleted">Callback on completed</param>
		public static void PrepareDataProtection(this IDataProtectionBuilder dataProtection, string applicationName = null, int expies = 7, Action<IDataProtectionBuilder> onCompleted = null)
		{
			dataProtection
				.SetApplicationName(applicationName ?? UtilityService.GetAppSetting("DataProtection:Name:Application", "VIEApps-NGX"))
				.SetDefaultKeyLifetime(TimeSpan.FromDays(expies > 0 ? expies : 7))
				.UseCryptographicAlgorithms(new AuthenticatedEncryptorConfiguration
				{
					EncryptionAlgorithm = EncryptionAlgorithm.AES_256_CBC,
					ValidationAlgorithm = ValidationAlgorithm.HMACSHA256
				})
				.PersistKeysToDistributedCache(new DistributedXmlRepositoryOptions
				{
					Key = UtilityService.GetAppSetting("DataProtection:Key", "DataProtection-Keys"),
					CacheOptions = new DistributedCacheEntryOptions
					{
						AbsoluteExpiration = new DateTimeOffset(DateTime.Now.AddDays(expies > 0 ? expies : 7))
					}
				});

			if ("true".IsEquals(UtilityService.GetAppSetting("DataProtection:DisableAutomaticKeyGeneration")))
				dataProtection.DisableAutomaticKeyGeneration();

			onCompleted?.Invoke(dataProtection);
		}

		/// <summary>
		/// Prepares the IIS Servers' options
		/// </summary>
		/// <param name="options"></param>
		/// <param name="onCompleted"></param>
		public static void PrepareIISServerOptions(IISServerOptions options, Action<IISServerOptions> onCompleted = null)
		{
			options.AutomaticAuthentication = false;
			onCompleted?.Invoke(options);
		}

		/// <summary>
		/// Prepares the response compressions' options
		/// </summary>
		/// <param name="options"></param>
		/// <param name="onCompleted"></param>
		public static void PrepareResponseCompression(ResponseCompressionOptions options, Action<ResponseCompressionOptions> onCompleted = null)
		{
			options.EnableForHttps = true;
			options.Providers.Add<ZstdCompressionProvider>();
#if !NETSTANDARD2_0
			options.Providers.Add<BrotliCompressionProvider>();
#endif
			options.Providers.Add<GzipCompressionProvider>();
			options.Providers.Add<DeflateCompressionProvider>();
			options.MimeTypes = "image/bmp,image/x-icon,image/svg+xml,application/rss+xml,application/atom+xml,application/xhtml+xml,application/ld+json,application/pdf,application/msword,application/vnd.ms-excel,application/vnd.ms-powerpoint,application/vnd.openxmlformats-officedocument.wordprocessingml.document,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet,application/vnd.openxmlformats-officedocument.presentationml.presentation".ToArray().Concat(ResponseCompressionDefaults.MimeTypes);
			onCompleted?.Invoke(options);
		}

		/// <summary>
		/// Gets the remote IP address
		/// </summary>
		/// <param name="context"></param>
		/// <returns></returns>
		public static IPAddress GetRemoteIPAddress(this HttpContext context)
		{
			try
			{
				var forwardedIP = context.GetHeaderParameter("X-Forwarded-For");
				return string.IsNullOrWhiteSpace(forwardedIP) ? context.Connection.RemoteIpAddress : IPAddress.Parse(forwardedIP);
			}
			catch
			{
				return context.Connection.RemoteIpAddress;
			}
		}

		/// <summary>
		/// Gets the listening port
		/// </summary>
		/// <param name="args"></param>
		/// <returns></returns>
		public static int GetListeningPort(string[] args = null)
			=> Int32.TryParse(args?.FirstOrDefault(a => a.IsStartsWith("/port:"))?.Replace("/port:", "") ?? UtilityService.GetAppSetting("Port"), out var port) && port > IPEndPoint.MinPort && port < IPEndPoint.MaxPort
				? port
				: UtilityService.GetRandomNumber(8001, 8999);
		#endregion

		#region Encryption keys
		static string _EncryptionKey = null, _ValidationKey = null, _JWTKey = null;
		static byte[] _ECCKey = null;
		static string _RSAKey = null, _RSAExponent = null, _RSAModulus = null;
		static RSA _RSA = null;

		/// <summary>
		/// Geths the key for encrypting/decrypting data with AES
		/// </summary>
		public static string EncryptionKey => Global._EncryptionKey ?? (Global._EncryptionKey = UtilityService.GetAppSetting("Keys:Encryption", "VIEApps-c98c6942-Default-0ad9-AES-40ed-Encryption-9e53-Key-65c501fcf7b3"));

		/// <summary>
		/// Gets the key for validating
		/// </summary>
		public static string ValidationKey => Global._ValidationKey ?? (Global._ValidationKey = UtilityService.GetAppSetting("Keys:Validation", "VIEApps-49d8bd8c-Default-babc-Data-43f4-Validation-bc30-Key-355b0891dc0f"));

		/// <summary>
		/// Gets the key for validating/signing a JSON Web Token
		/// </summary>
		/// <returns></returns>
		public static string JWTKey => Global._JWTKey ?? (Global._JWTKey = Global.ValidationKey.GetHMACHash(Global.EncryptionKey, "BLAKE256").ToBase64Url());

		/// <summary>
		/// Gets the key for encrypting/decrypting data with ECCsecp256k1
		/// </summary>
		public static BigInteger ECCKey => ECCsecp256k1.GetPrivateKey(Global._ECCKey ?? (Global._ECCKey = UtilityService.GetAppSetting("Keys:ECC", "MD9g3THNC0Z1Ulk+5eGpijotaR5gtv/mzMzfMa5Oio3gOCCSbpCZe5SBIsvdzyof3rFVFgBxOXBM0QgyhBgaCSVkUGaLko5YAmX8qJ6ThORAwrOJNGqNx08y3l0b+A3jkWdvqVVnu6oS7QfnAPaOp4QjMC0Uxpl/2E3QpsI+vNZ9HkWx4mTJeW1AegNmmvov+KhzgWXt8HuT6Vys/MWGxoWPq+ooDGPAfmeVZiY+8GyY4zgMisdqUObEejaAj+gQd+nnnpI8YOFimjir8fp5eP/rT1t6urYcHNUGjsHvPZUAC7uczE3M3ZIhPXz4iT5MDBtonUGsTnrKZKh/NGGvaC/DAhptFIsnjOlLbAyiXmY=").Base64ToBytes().Decrypt()));

		/// <summary>
		/// Gets the key for encrypting/decrypting data with ECCsecp256k1
		/// </summary>
		public static ECCsecp256k1.Point ECCPublicKey => ECCsecp256k1.GeneratePublicKey(Global.ECCKey);

		/// <summary>
		/// Gets the key for encrypting/decrypting data with RSA
		/// </summary>
		public static string RSAKey => Global._RSAKey ?? (Global._RSAKey = UtilityService.GetAppSetting("Keys:RSA", "DA90WJt+jHmBfNlAS31qY3OS+3iUfwN7Gg+bKUm5RxqV13y7eh4daubWAHqtbrPS/Qw5F3d3D26yEo5FZroGvhyFGpfqJqeoz9EhsByn8hZZwns09qtITU6Wbqi74mQe9/h7Xp/57sJUDKssiTFKZYC+OS9RFytJDFXZF8zVoMDQmdG8f7lD6t16bIk27+KwX3OzdSoPOtNalSAwWxZVKchL23NXbHR6EAhnqouLWGHXTOBLIuOnJdqFE8IzgwuffFJ53iq47K7ILC2mAm3DEyv+j24VBYE/EcB8GBLGVlo4uv3tNaDIw9isTlxyETtZwR+NbV7JXOl3j/wKjCL2U/nsfPzQhAMC58+0oKeda2fCV4cXtg/EyrQSpjn56S04BybThgJjoYF1Vf1FqmaNLB9GaV73PLQKUPLY3qFws7k6og5A08eNsgUVfcZqO1iqVUJDbJHCuPgygnRMSsamGS8oWBtSb/rDto+jdpx2oC/KhNA2zMkhYiIO7DtK7sdwo0XeDjid7aipP+bsIuAGmRmt1RgklF65DGcvbglEPSziopUH2hfvbKhtxD+9gp4RrO7KZPrcFKaP8YOKAh05bAvNKwH6Bou3TKPXSjxzalAJqdHzjZNOLmNsfgS2+Y0J9BJhrGMTZtKqjtkbM2qYLkD8DONGdmUmud0TYjBLQVwesScjXxZsYyyohnU+vzqVD6AOxkc9FcU2RMEnSrCu7HAKTTo930v3p4S1iQrKDXn0zrIvDuX5m0LzeUJcV1WJUsu+n6lQCwDKWYZkNpGnJfodl2TtCjt82etcZMyU13Tpoo1M7oyFqlKjcUmy3hzmqfTqbG2AM348VTg9O3jgJxe9kBu5/Gf5tJXvNKaG3sXIh5Ym8pJ08tpE2DS3v3hlPCOD8YsqouW4FzBMmBgNykY5XjtgYZgDHPxCSlIQSuu19Iv6fXk5lDWjJ1Lx3RqRiXbRk7Xj6wlwu/WlomRRzwyO9fL5W89Gj1BaeYVGK+tBnGs9DFVBIIqlrpDyMOVRhkFayZ5J96r+guuZqmHiq+e4JYIC7aYHMT78n8F8DbWbV7hcnyLTe+e5zFQ4WmuBcPlP3ne4YT+Rs/G2NWvdHKmMDOj91CfyuCCgIFSA2/N8gmElrwt3t2yofkhC2tbJEwLCbErupxC/ttjQkjnqEy84me1mR3rkjRNrhbWer3OLAFNwaVMpX6XkcDuGn7evG9Km73Sv8f7y3G2jH9pj5D67T6iLywiyL0s/4Hs+m+VdRRDagWc9P/I+D9ub9tdD8zYTe89UVHzBGpAA3rA7xlowSZNpN2RQC/j0x2J32uy7sSBOh4U8OcJaAJCZjGZjobrhOr6jQJgNpzs8Zx9L/zTGHRDHb0DI6WOAG++KYkcNYqPS1/aewNE8wSMMaZVRkV4Lp7zx4jj3G6+hj80ZOtpRVto7sVoTH34wbzhz0M+NpunGN/ozvmumGeHqZVSQCwnOSnZjiDg+NJU24nmAwv0m0Bc2fY57M50M14gdfBa0ezuCyElMdySr6Kt1ftFtR5NHl/jHjzD+PPq5Bgzgu8uK06iJtRwOvG4K5RrVcIpoj1absbc+Lh22Ri887iLTxZf7uQyau13FXUbpk2eAwKy1oi5RVYT8MTiijSFhct8xCFj359WYSWq5On7onMn39cWPFEFOKxw48aWu/pyLFjRdZgFxlNvEUgBIie/kI+bj3vlBAaTD+3MWFnCrkLcd1flp4nuyQj0iL2xX8pE49FlSNhkkcF2eHF48JaHrNbpnoFLlUKPg98225M0LR2Qxz/rz9uH7P+YEkrQgcO1fYnRbuFx2o5BJ5PdB45B9GmmpdIZJlP2gagxiWqDdotASjD3pfr17S8jL02bko9oBpmf1Eh5lQYyjYDnNjHmYv3nLRcCd8BKxyksAfqv8lOhpvLsKnwHhFVG2yefKOdmC/M3SGwxDabUI7Xv0kA8+COvGq6AC+sLXHydfPN901UjcvRJwNk85yTJO94zwLUUFgVFQNJtEVbarpPsDGYcAeuyF+ccN74HlVvdi8h9WyT1en39hWO8elhTrEZTDB/1ZNfi9Q6iTJYHrLCqw8vaABdBpN4bEm/XEV2gQE923YuItiPAznDCEl0En5VzYQSOT+mENq6XZTVdu1peSFvmexDoNwreK0waGtCYgmbxMnhXq").Decrypt());

		/// <summary>
		/// Gest the instance of RSA
		/// </summary>
		public static RSA RSA => Global._RSA ?? (Global._RSA = Global.CreateRSA());

		/// <summary>
		/// Creates the instance of RSA
		/// </summary>
		/// <returns></returns>
		public static RSA CreateRSA()
		{
			Global._RSA = string.IsNullOrWhiteSpace(Global.RSAKey)
				? RSA.Create()
				: CryptoService.CreateRSA(Global.RSAKey);
			if (Global._RSA.KeySize != 2048)
			{
				Global._RSA = RSA.Create();
				Global._RSA.KeySize = 2048;
			}
			Global.Logger.LogInformation($"RSA was initialized [{Global._RSA.GetType()}] - Key size: {Global._RSA.KeySize} bits");
			return Global._RSA;
		}

		/// <summary>
		/// Gets the exponent of RSA
		/// </summary>
		public static string RSAExponent => Global._RSAExponent ?? (Global._RSAExponent = Global.RSA.ExportParameters(false).Exponent.ToHex());

		/// <summary>
		/// Gets the modulus of the RSA
		/// </summary>
		public static string RSAModulus => Global._RSAModulus ?? (Global._RSAModulus = Global.RSA.ExportParameters(false).Modulus.ToHex());
		#endregion

		#region Session
		/// <summary>
		/// Sets the session information
		/// </summary>
		/// <param name="context"></param>
		/// <param name="sessionID"></param>
		/// <param name="user"></param>
		/// <param name="developerID"></param>
		/// <param name="appID"></param>
		/// <returns></returns>
		public static Session SetSession(this HttpContext context, Session session, string sessionID = null, IUser user = null, string developerID = null, string appID = null)
		{
			session = session ?? Global.GetSession(context.Request.Headers.ToDictionary(), context.Request.QueryString.ToDictionary(), $"{context.GetRemoteIPAddress()}", sessionID, user);
			if (!string.IsNullOrWhiteSpace(developerID) && developerID.IsValidUUID())
				session.DeveloperID = developerID;
			if (!string.IsNullOrWhiteSpace(appID) && appID.IsValidUUID())
				session.AppID = appID;
			return context.SetItem("Session", session);
		}

		static readonly string[] SessionAttributes = new[] { "SessionID", "DeviceID", "DeveloperID", "AppID", "AppName", "AppPlatform" };

		/// <summary>
		/// Gets the session information
		/// </summary>
		/// <param name="header"></param>
		/// <param name="query"></param>
		/// <param name="ipAddress"></param>
		/// <param name="sessionID"></param>
		/// <param name="user"></param>
		/// <param name="onCompleted"></param>
		/// <returns></returns>
		public static Session GetSession(Dictionary<string, string> header, Dictionary<string, string> query, string ipAddress, string sessionID = null, IUser user = null, Action<Session> onCompleted = null)
		{
			var (appName, appPlatform, appOrigin) = Global.GetAppInfo(header, query, ipAddress);
			var session = new Session
			{
				IP = ipAddress,
				SessionID = sessionID ?? "",
				User = user != null ? new User(user) : User.GetDefault(sessionID),
				DeviceID = UtilityService.GetAppParameter("x-device-id", header, query),
				DeveloperID = UtilityService.GetAppParameter("x-developer-id", header, query),
				AppID = UtilityService.GetAppParameter("x-app-id", header, query),
				AppAgent = UtilityService.GetAppParameter("user-agent", header, query, "N/A"),
				AppMode = UtilityService.GetAppParameter("x-app-mode", header, query, "Client"),
				AppName = appName,
				AppPlatform = appPlatform,
				AppOrigin = appOrigin
			};
			SessionAttributes.ForEach(name =>
			{
				try
				{
					session.SetAttributeValue(name, session.GetAttributeValue(name).ToString().Url64Decode());
				}
				catch { }
			});
			onCompleted?.Invoke(session);
			return session;
		}

		/// <summary>
		/// Gets the session information
		/// </summary>
		/// <param name="context"></param>
		/// <param name="sessionID"></param>
		/// <param name="user"></param>
		/// <returns></returns>
		public static Session GetSession(this HttpContext context, string sessionID = null, IUser user = null)
		{
			var session = context?.GetItem<Session>("Session") ?? context?.SetSession(null, sessionID, user ?? context.User?.Identity as IUser);
			if (session != null && (string.IsNullOrWhiteSpace(session.SessionID) || string.IsNullOrWhiteSpace(session.DeviceID)))
			{
				var name = $"{UtilityService.GetAppSetting("DataProtection:Name:Session", ".VIEApps-Session")}-Info";
				var cookie = context?.Request.Cookies[name];
				if (!string.IsNullOrWhiteSpace(cookie))
					try
					{
						var info = cookie.Base58Decode(true).Decrypt(Global.EncryptionKey).GetString().ToList("|");
						if (string.IsNullOrWhiteSpace(session.SessionID) && info.Count > 0)
							session.SessionID = session.User.SessionID = info[0];
						if (string.IsNullOrWhiteSpace(session.DeviceID) && info.Count > 1)
							session.DeviceID = info[1];
					}
					catch { }
			}
			return session ?? Global.GetSession(null, null, "127.0.0.1", sessionID, user);
		}

		/// <summary>
		/// Gets the session information
		/// </summary>
		/// <param name="sessionID"></param>
		/// <param name="user"></param>
		/// <returns></returns>
		public static Session GetSession(string sessionID = null, IUser user = null)
			=> Global.GetSession(Global.CurrentHttpContext, sessionID, user);

		internal static async Task<JToken> GetSessionAsync(this HttpContext context, Session session, string authenticateToken = null, ILogger logger = null, string objectName = null, string correlationID = null)
		{
			RouterRpcGate.Releaser? ticket = null;
			var stopwatch = Stopwatch.StartNew();
			try
			{
				ticket = await Global.RpcGate.TryEnterAsync(context.RequestAborted).ConfigureAwait(false);
				if (ticket == null)
				{
					Global.Statistics.RpcRejected();
					throw new SystemBusyException();
				}
				Global.Statistics.RpcEntered();
				using (ticket.Value)
				{
					session = session ?? context.GetSession();
					authenticateToken = authenticateToken ?? session.GetAuthenticateToken();
					var requestInfo = new RequestInfo(session, "Users", "Session", "GET")
					{
						Header = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
						{
							["x-app-token"] = authenticateToken
						},
						Extra = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
						{
							["Signature"] = authenticateToken.GetHMACSHA256(Global.ValidationKey)
						},
						CorrelationID = correlationID ?? context.GetCorrelationID()
					};
					if (context.ContainsKey("x-logs"))
						requestInfo.Header["x-logs"] = "1";
					if (context.ContainsKey("x-auth-logs"))
						requestInfo.Header["x-auth-logs"] = "1";

					return await context.CallServiceAsync(requestInfo, context.RequestAborted, logger, objectName).ConfigureAwait(false);
				}
			}
			catch (Exception)
			{
				throw;
			}
			finally
			{
				if (ticket != null)
					Global.Statistics.RpcCompleted(stopwatch);
			}
		}

		/// <summary>
		/// Stores some important information of the session into encrypted cookie
		/// </summary>
		/// <param name="context"></param>
		/// <param name="session"></param>
		/// <returns></returns>
		public static Session StoreSession(this HttpContext context, Session session = null)
		{
			session = session ?? context?.GetSession();
			if (!string.IsNullOrWhiteSpace(session?.SessionID) && !string.IsNullOrWhiteSpace(session?.DeviceID))
			{
				var name = $"{UtilityService.GetAppSetting("DataProtection:Name:Session", ".VIEApps-Session")}-Info";
				try
				{
					var cookie = context.Request.Cookies[name];
					var info = string.IsNullOrWhiteSpace(cookie) ? null : cookie.Decrypt(Global.EncryptionKey, true).ToList("|");
					if (info == null || info.Count < 2 || !info[0].Equals(session.SessionID) || !info[1].Equals(session.DeviceID))
						context.Response.Cookies.Append(name, $"{session.SessionID}|{session.DeviceID}".ToBytes().Encrypt(Global.EncryptionKey).ToBase58(true), new CookieOptions { Expires = DateTime.Now.AddDays(366) });
				}
				catch { }
			}
			return session;
		}

		/// <summary>
		/// Registers the session
		/// </summary>
		/// <param name="context"></param>
		/// <param name="session"></param>
		/// <returns></returns>
		public static async Task<JToken> RegisterSessionAsync(this HttpContext context, Session session)
		{
			RouterRpcGate.Releaser? ticket = null;
			var stopwatch = Stopwatch.StartNew();
			try
			{
				ticket = await Global.RpcGate.TryEnterAsync(context.RequestAborted).ConfigureAwait(false);
				if (ticket == null)
				{
					Global.Statistics.RpcRejected();
					throw new SystemBusyException();
				}
				Global.Statistics.RpcEntered();
				using (ticket.Value)
				{
					session.DeviceID = string.IsNullOrWhiteSpace(session.DeviceID) ? $"{UtilityService.NewUUID}@vieapps-ngx" : session.DeviceID;
					session.SessionID = session.User.SessionID = !string.IsNullOrWhiteSpace(session.User.SessionID)
						? session.User.SessionID
						: !string.IsNullOrWhiteSpace(session.SessionID)
							? session.SessionID
							: UtilityService.NewUUID;
					var body = session.GetSessionBody().ToString(Formatting.None);
					var requestInfo = new RequestInfo(session, "Users", "Session", "POST")
					{
						Body = body,
						Extra = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
						{
							["Signature"] = body.GetHMACSHA256(Global.ValidationKey)
						},
						CorrelationID = context.GetCorrelationID()
					};
					if (context.ContainsKey("x-logs"))
						requestInfo.Header["x-logs"] = "1";
					if (context.ContainsKey("x-auth-logs"))
						requestInfo.Header["x-auth-logs"] = "1";

					var response = await context.CallServiceAsync(requestInfo, context.RequestAborted, Global.Logger, "Authentications").ConfigureAwait(false);
					context.StoreSession(session);

					return response;
				}
			}
			catch (Exception)
			{
				throw;
			}
			finally
			{
				if (ticket != null)
					Global.Statistics.RpcCompleted(stopwatch);
			}
		}

		/// <summary>
		/// Checks to see the session is existed or not
		/// </summary>
		/// <param name="context"></param>
		/// <param name="session">The session for checking</param>
		/// <param name="logger">The local logger</param>
		/// <param name="objectName">The name of object to write into log</param>
		/// <returns></returns>
		public static async Task<bool> IsSessionExistAsync(this HttpContext context, Session session, ILogger logger = null, string objectName = null, string correlationID = null)
		{
			if (!string.IsNullOrWhiteSpace(session?.SessionID))
				try
				{
					RouterRpcGate.Releaser? ticket = null;
					var stopwatch = Stopwatch.StartNew();
					try
					{
						ticket = await Global.RpcGate.TryEnterAsync(context.RequestAborted).ConfigureAwait(false);
						if (ticket == null)
						{
							Global.Statistics.RpcRejected();
							throw new SystemBusyException();
						}
						Global.Statistics.RpcEntered();
						using (ticket.Value)
						{
							var requestInfo = new RequestInfo(session, "Users", "Session", "EXIST")
							{
								CorrelationID = correlationID ?? context.GetCorrelationID()
							};
							if (context.ContainsKey("x-logs"))
								requestInfo.Header["x-logs"] = "1";
							if (context.ContainsKey("x-auth-logs"))
								requestInfo.Header["x-auth-logs"] = "1";
							var json = await context.CallServiceAsync(requestInfo, context.RequestAborted, logger, objectName).ConfigureAwait(false);
							return session.SessionID.IsEquals(json.Get<string>("ID")) && json?["Existed"] is JValue isExisted && isExisted.Value != null && "true".IsEquals(isExisted.Value.ToString());
						}
					}
					catch (Exception)
					{
						throw;
					}
					finally
					{
						if (ticket != null)
							Global.Statistics.RpcCompleted(stopwatch);
					}
				}
				catch (Exception ex)
				{
					await context.WriteLogsAsync(logger, objectName, $"Error occurred while checking the existing of a session => {ex.Message}", ex, Global.ServiceName, LogLevel.Error, correlationID).ConfigureAwait(false);
				}
			return false;
		}

		/// <summary>
		/// Checks to see the session is existed or not
		/// </summary>
		/// <param name="context"></param>
		/// <param name="logger">The local logger</param>
		/// <param name="objectName">The name of object to write into log</param>
		/// <returns></returns>
		public static Task<bool> IsSessionExistAsync(this HttpContext context, ILogger logger = null, string objectName = null, string correlationID = null)
			=> context.IsSessionExistAsync(context.GetSession(), logger, objectName, correlationID);

		/// <summary>
		/// Checks to see the session is existed or not
		/// </summary>
		/// <param name="session">The session for checking</param>
		/// <param name="logger">The local logger</param>
		/// <param name="objectName">The name of object to write into log</param>
		/// <returns></returns>
		public static Task<bool> IsSessionExistAsync(this Session session, ILogger logger = null, string objectName = null, string correlationID = null)
			=> Global.IsSessionExistAsync(Global.CurrentHttpContext, session, logger, objectName, correlationID);

		/// <summary>
		/// Gets the encrypted identity of this session
		/// </summary>
		/// <param name="session"></param>
		/// <returns></returns>
		public static string GetEncryptedID(this Session session)
			=> session.GetEncryptedID(session.SessionID, Global.EncryptionKey, Global.ValidationKey);

		/// <summary>
		/// Gets the JSON that presents this session for working with client apps
		/// </summary>
		/// <param name="session"></param>
		/// <param name="onGetSessionJsonCompleted"></param>
		/// <param name="onGetAuthenticateTokenCompleted"></param>
		/// <returns></returns>
		public static JToken GetSessionJson(this Session session, Action<JToken> onGetSessionJsonCompleted = null, Action<JObject> onGetAuthenticateTokenCompleted = null)
		{
			var encryptionKey = session.GetEncryptionKey(Global.EncryptionKey);
			var encryptionIV = session.GetEncryptionIV(Global.EncryptionKey);
			var sessionJson = new JObject
			{
				{ "ID", session.GetEncryptedID() },
				{ "DeviceID", session.DeviceID },
				{ "Token", session.GetAuthenticateToken(onGetAuthenticateTokenCompleted) },
				{ "Keys", new JObject
					{
						{
							"RSA",
							new JObject
							{
								{ "Exponent", Global.RSAExponent },
								{ "Modulus", Global.RSAModulus }
							}
						},
						{
							"AES",
							new JObject
							{
								{ "Key", encryptionKey.ToHex() },
								{ "IV", encryptionIV.ToHex() }
							}
						},
						{
							"JWT",
							Global.JWTKey.Encrypt(encryptionKey, encryptionIV)
						}
					}
				}
			};
			onGetSessionJsonCompleted?.Invoke(sessionJson);
			return sessionJson;
		}

		/// <summary>
		/// Gets the JSON that presents this session for working with client apps
		/// </summary>
		/// <param name="requestInfo"></param>
		/// <param name="onGetSessionJsonCompleted"></param>
		/// <param name="onGetAuthenticateTokenCompleted"></param>
		/// <returns></returns>
		public static JToken GetSessionJson(this RequestInfo requestInfo, Action<JToken> onGetSessionJsonCompleted = null, Action<JObject> onGetAuthenticateTokenCompleted = null)
			=> requestInfo.Session.GetSessionJson(onGetSessionJsonCompleted, onGetAuthenticateTokenCompleted);

		/// <summary>
		/// Gets the JSON that presents this session for working with APIs
		/// </summary>
		/// <param name="session"></param>
		/// <param name="isOnline"></param>
		/// <param name="onCompleted"></param>
		/// <returns></returns>
		public static JToken GetSessionBody(this Session session, bool isOnline = true, Action<JToken> onCompleted = null)
		{
			var sessionBody = new JObject
			{
				{ "ID", session.SessionID },
				{ "IssuedAt", DateTime.Now },
				{ "RenewedAt", DateTime.Now },
				{ "ExpiredAt", DateTime.Now.AddDays(90) },
				{ "UserID", session.User.ID },
				{ "AccessToken", session.User.GetAccessToken(Global.ECCKey) },
				{ "IP", session.IP },
				{ "DeviceID", session.DeviceID },
				{ "DeveloperID", session.DeveloperID },
				{ "AppID", session.AppID },
				{ "AppInfo", $"{session.AppName} @ {session.AppPlatform}" },
				{ "OSInfo", $"{session.AppAgent.GetOSInfo()} [{session.AppAgent}]" },
				{ "Verified", session.Verified },
				{ "Online", isOnline }
			};
			onCompleted?.Invoke(sessionBody);
			return sessionBody;
		}

		/// <summary>
		/// Gets the JSON that presents this session for working with APIs
		/// </summary>
		/// <param name="requestInfo"></param>
		/// <param name="isOnline"></param>
		/// <param name="onCompleted"></param>
		/// <returns></returns>
		public static JToken GetSessionBody(this RequestInfo requestInfo, bool isOnline = true, Action<JToken> onCompleted = null)
			=> requestInfo.Session?.GetSessionBody(isOnline, onCompleted);

		/// <summary>
		/// Updates the JSON that presents this session for working with APIs
		/// </summary>
		/// <param name="requestInfo"></param>
		/// <param name="session"></param>
		/// <param name="isOnline"></param>
		/// <param name="onCompleted"></param>
		/// <returns></returns>
		public static JToken UpdateSessionBody(this RequestInfo requestInfo, JToken session, bool isOnline = true, Action<JToken> onCompleted = null)
		{
			session = session ?? requestInfo.GetSessionBody(isOnline);
			session["RenewedAt"] = DateTime.Now;
			session["ExpiredAt"] = DateTime.Now.AddDays(90);
			session["IP"] = requestInfo.Session.IP;
			session["DeviceID"] = requestInfo.Session.DeviceID;
			session["DeveloperID"] = requestInfo.Session.DeveloperID;
			session["AppID"] = requestInfo.Session.AppID;
			session["AppInfo"] = $"{requestInfo.Session.AppName} @ {requestInfo.Session.AppPlatform}";
			session["OSInfo"] = $"{requestInfo.Session.AppAgent.GetOSInfo()} [{requestInfo.Session.AppAgent}]";
			session["Online"] = isOnline;
			onCompleted?.Invoke(session);
			return session;
		}
		#endregion

		#region Authenticate token
		/// <summary>
		/// Gets the authenticate ticket of this session
		/// </summary>
		/// <param name="session"></param>
		/// <param name="onCompleted"></param>
		/// <returns></returns>
		public static string GetAuthenticateToken(this Session session, Action<JObject> onCompleted = null)
		{
			if (session == null || session.User == null)
				return null;
			session.User.SessionID = session.SessionID;
			return session.User.GetAuthenticateToken(Global.EncryptionKey, Global.JWTKey, payload =>
			{
				payload["2fa"] = $"{session.Verified}|{UtilityService.NewUUID}".Encrypt(Global.EncryptionKey, true);
				payload["dev"] = (session.DeveloperID ?? "").Encrypt(Global.EncryptionKey, true);
				payload["app"] = (session.AppID ?? "").Encrypt(Global.EncryptionKey, true);
				onCompleted?.Invoke(payload);
			});
		}

		/// <summary>
		/// Updates this session with information of authenticate token
		/// </summary>
		/// <param name="context"></param>
		/// <param name="session"></param>
		/// <param name="authenticateToken"></param>
		/// <param name="expiredAfter"></param>
		/// <param name="logger"></param>
		/// <param name="objectName"></param>
		/// <param name="correlationID"></param>
		/// <returns></returns>
		public static Task UpdateWithAuthenticateTokenAsync(this HttpContext context, Session session, string authenticateToken, int expiredAfter, ILogger logger, string objectName, string correlationID)
			=> context.UpdateWithAuthenticateTokenAsync(session, authenticateToken, expiredAfter, null, null, null, logger, objectName, correlationID);

		/// <summary>
		/// Updates this session with information of authenticate token
		/// </summary>
		/// <param name="context"></param>
		/// <param name="session"></param>
		/// <param name="authenticateToken"></param>
		/// <param name="expiredAfter"></param>
		/// <param name="onAuthenticateTokenParsed"></param>
		/// <param name="updateWithAccessTokenAsync"></param>
		/// <param name="onAccessTokenParsed"></param>
		/// <param name="logger"></param>
		/// <param name="objectName"></param>
		/// <param name="correlationID"></param>
		/// <returns></returns>
		public static async Task UpdateWithAuthenticateTokenAsync(this HttpContext context, Session session, string authenticateToken, int expiredAfter = 0, Action<JObject, User> onAuthenticateTokenParsed = null, Func<HttpContext, Session, string, Action<JObject, User>, Task> updateWithAccessTokenAsync = null, Action<JObject, User> onAccessTokenParsed = null, ILogger logger = null, string objectName = null, string correlationID = null)
		{
			// step 1: get user
			try
			{
				session.User = authenticateToken.ParseAuthenticateToken(Global.EncryptionKey, Global.JWTKey, expiredAfter, (payload, user) =>
				{
					try
					{
						if (!user.ID.Equals(""))
							session.Verified = "true".IsEquals(payload.Get("2fa", "").Decrypt(Global.EncryptionKey, true).ToArray("|").First());
						session.DeveloperID = payload.Get("dev", "").Decrypt(Global.EncryptionKey, true);
						session.AppID = payload.Get("app", "").Decrypt(Global.EncryptionKey, true);
					}
					catch { }
					onAuthenticateTokenParsed?.Invoke(payload, user);
				});
				session.SessionID = session.User.SessionID = string.IsNullOrWhiteSpace(session.User.SessionID) ? UtilityService.NewUUID : session.User.SessionID;
			}
			catch (Exception ex)
			{
				if (ex is InvalidTokenSignatureException)
				{
					var parts = authenticateToken.ToArray('.', true);
					await context.WriteLogsAsync("Authentications", $"JWT authenticate token signature is invalid\r\n> Header: {parts[0]}\r\n> Payload: {parts[1]}\r\n> Signature: {parts[2]}\r\n> Sign key: {Global.JWTKey}", null, Global.ServiceName, LogLevel.Error, correlationID).ConfigureAwait(false);
				}
				else
					await context.WriteLogsAsync("Authentications", $"JWT authenticate token is invalid ==> {authenticateToken}", ex, Global.ServiceName, LogLevel.Error).ConfigureAwait(false);
				throw;
			}

			// step 2: get roles/privileges
			try
			{
				if (string.IsNullOrWhiteSpace(session.User.ID))
				{
					session.User.Roles = new List<string> { $"{SystemRole.All}" };
					session.User.Privileges = new List<Privilege>();
				}
				else
				{
					if (updateWithAccessTokenAsync != null)
						await updateWithAccessTokenAsync(context, session, authenticateToken, onAccessTokenParsed).ConfigureAwait(false);
					else
						await context.UpdateWithAccessTokenAsync(session, authenticateToken, onAccessTokenParsed, logger, objectName, correlationID).ConfigureAwait(false);
				}
			}
			catch (Exception ex)
			{
				throw ex is TokenExpiredException || ex is InvalidTokenException || ex is InvalidTokenSignatureException || ex is SessionExpiredException || ex is InvalidSessionException || ex is SessionNotFoundException ? ex : new InvalidSessionException(ex);
			}
		}

		/// <summary>
		/// Updates this session with information of authenticate token
		/// </summary>
		/// <param name="session"></param>
		/// <param name="authenticateToken"></param>
		/// <param name="expiredAfter"></param>
		/// <param name="onAuthenticateTokenParsed"></param>
		/// <param name="updateWithAccessTokenAsync"></param>
		/// <param name="onAccessTokenParsed"></param>
		/// <param name="logger"></param>
		/// <param name="objectName"></param>
		/// <param name="correlationID"></param>
		/// <returns></returns>
		public static Task UpdateWithAuthenticateTokenAsync(Session session, string authenticateToken, int expiredAfter = 0, Action<JObject, User> onAuthenticateTokenParsed = null, Func<HttpContext, Session, string, Action<JObject, User>, Task> updateWithAccessTokenAsync = null, Action<JObject, User> onAccessTokenParsed = null, ILogger logger = null, string objectName = null, string correlationID = null)
			=> Global.UpdateWithAuthenticateTokenAsync(Global.CurrentHttpContext, session, authenticateToken, expiredAfter, onAuthenticateTokenParsed, updateWithAccessTokenAsync, onAccessTokenParsed, logger, objectName, correlationID);

		/// <summary>
		/// Updates this session with information of access token
		/// </summary>
		/// <param name="context"></param>
		/// <param name="session"></param>
		/// <param name="authenticateToken"></param>
		/// <param name="onAccessTokenParsed"></param>
		/// <param name="logger"></param>
		/// <param name="objectName"></param>
		/// <param name="correlationID"></param>
		/// <returns></returns>
		public static async Task UpdateWithAccessTokenAsync(this HttpContext context, Session session, string authenticateToken = null, Action<JObject, User> onAccessTokenParsed = null, ILogger logger = null, string objectName = null, string correlationID = null)
		{
			// get session of authenticated user and verify with access token
			var sessionJson = await context.GetSessionAsync(session, authenticateToken, logger, objectName).ConfigureAwait(false) ?? throw new SessionNotFoundException();

			// check expiration
			if (!DateTime.TryParse(sessionJson.Get<string>("ExpiredAt"), out var expiredAt) || expiredAt < DateTime.Now)
			{
				await context.WriteLogsAsync("Authentications", $"Session is expired\r\n> Time: {sessionJson.Get<string>("ExpiredAt")}\r\n> {sessionJson}", null, Global.ServiceName, LogLevel.Error).ConfigureAwait(false);
				throw new SessionExpiredException();
			}

			// get user with privileges
			var accessToken = sessionJson.Get<string>("AccessToken");
			User user;
			try
			{
				user = accessToken.ParseAccessToken(Global.ECCKey, onAccessTokenParsed);
			}
			catch (Exception ex)
			{
				if (ex is InvalidTokenSignatureException)
				{
					var parts = accessToken.ToArray('.', true);
					var key = ECCsecp256k1.GetPublicKey(Global.ECCKey.GenerateECCPublicKey()).ToHex();
					var signature = $"{parts[0]}.{parts[1]}".GetHMAC(key, "BLAKE256", false).ToBase64Url(true);
					await context.WriteLogsAsync("Authentications", $"JWT access token signature is invalid\r\n> Header: {parts[0]}\r\n> Payload: {parts[1]}\r\n> Signature: {parts[2]}\r\n> Sign key: {key}\r\n> Compute signature: {signature}", null, Global.ServiceName, LogLevel.Error).ConfigureAwait(false);
				}
				else
					await context.WriteLogsAsync("Authentications", $"JWT access token is invalid ==> {accessToken}", ex, Global.ServiceName, LogLevel.Error).ConfigureAwait(false);
				throw;
			}

			// check identity
			var isUserIDMatched = session.User.ID.Equals(user.ID);
			var isSessionIDMatched = session.User.SessionID.Equals(user.SessionID);
			if (!isUserIDMatched || !isSessionIDMatched)
				throw new InvalidSessionException($"Session is invalid [{isUserIDMatched}/{isSessionIDMatched}]");

			// update
			session.User = user;
		}

		/// <summary>
		/// Updates this session with information of access token
		/// </summary>
		/// <param name="session"></param>
		/// <param name="authenticateToken"></param>
		/// <param name="onAccessTokenParsed"></param>
		/// <param name="logger"></param>
		/// <param name="objectName"></param>
		/// <param name="correlationID"></param>
		/// <returns></returns>
		public static Task UpdateWithAccessTokenAsync(Session session, string authenticateToken, Action<JObject, User> onAccessTokenParsed = null, ILogger logger = null, string objectName = null, string correlationID = null)
			=> Global.UpdateWithAccessTokenAsync(Global.CurrentHttpContext, session, authenticateToken, onAccessTokenParsed, logger, objectName, correlationID);
		#endregion

		#region Authentication
		/// <summary>
		/// Determines the user of the current context is authenticated or not
		/// </summary>
		/// <param name="context"></param>
		/// <returns></returns>
		public static bool IsAuthenticated(this HttpContext context)
			=> context != null && context.User != null && context.User.Identity != null && context.User.Identity.IsAuthenticated;

		/// <summary>
		/// Determines the user of the current context is authenticated or not
		/// </summary>
		/// <returns></returns>
		public static bool IsAuthenticated()
			=> Global.IsAuthenticated(Global.CurrentHttpContext);

		/// <summary>
		/// Gets the user of the current context
		/// </summary>
		/// <param name="context"></param>
		/// <returns></returns>
		public static User GetUser(this HttpContext context)
			=> context != null && context.User != null && context.User.Identity != null && context.User.Identity is UserIdentity userIdentity
				? new User(userIdentity)
				: User.GetDefault();

		/// <summary>
		/// Gets the user of the current context
		/// </summary>
		/// <returns></returns>
		public static User GetUser()
			=> Global.GetUser(Global.CurrentHttpContext);
		#endregion

		#region Authorization
		/// <summary>
		/// Gets the state that determines the user is able to manage or not
		/// </summary>
		/// <param name="context"></param>
		/// <param name="serviceName">The name of the service</param>
		/// <param name="objectName">The name of the service's object</param>
		/// <param name="systemID">The identity of the business system</param>
		/// <param name="entityInfo">The identity of a specified business repository entity (means a business content-type at run-time) or type-name of an entity definition</param>
		/// <param name="objectID">The identity of the object</param>
		/// <param name="cancellationToken">The cancellation token</param>
		/// <returns></returns>
		public static Task<bool> CanManageAsync(this HttpContext context, string serviceName, string objectName, string systemID, string entityInfo, string objectID, CancellationToken cancellationToken = default)
			=> context != null
				? Router.GetService(serviceName).CanManageAsync(context.GetUser(), objectName, systemID, entityInfo, objectID, cancellationToken)
				: Task.FromResult(false);

		/// <summary>
		/// Gets the state that determines the user is able to moderate or not
		/// </summary>
		/// <param name="context"></param>
		/// <param name="serviceName">The name of the service</param>
		/// <param name="objectName">The name of the service's object</param>
		/// <param name="systemID">The identity of the business system</param>
		/// <param name="entityInfo">The identity of a specified business repository entity (means a business content-type at run-time) or type-name of an entity definition</param>
		/// <param name="objectID">The identity of the object</param>
		/// <param name="cancellationToken">The cancellation token</param>
		/// <returns></returns>
		public static Task<bool> CanModerateAsync(this HttpContext context, string serviceName, string objectName, string systemID, string entityInfo, string objectID, CancellationToken cancellationToken = default)
			=> context != null
				? Router.GetService(serviceName).CanModerateAsync(context.GetUser(), objectName, systemID, entityInfo, objectID, cancellationToken)
				: Task.FromResult(false);

		/// <summary>
		/// Gets the state that determines the user is able to edit or not
		/// </summary>
		/// <param name="context"></param>
		/// <param name="serviceName">The name of the service</param>
		/// <param name="objectName">The name of the service's object</param>
		/// <param name="systemID">The identity of the business system</param>
		/// <param name="entityInfo">The identity of a specified business repository entity (means a business content-type at run-time) or type-name of an entity definition</param>
		/// <param name="objectID">The identity of the object</param>
		/// <param name="cancellationToken">The cancellation token</param>
		/// <returns></returns>
		public static Task<bool> CanEditAsync(this HttpContext context, string serviceName, string objectName, string systemID, string entityInfo, string objectID, CancellationToken cancellationToken = default)
			=> context != null
				? Router.GetService(serviceName).CanEditAsync(context.GetUser(), objectName, systemID, entityInfo, objectID, cancellationToken)
				: Task.FromResult(false);

		/// <summary>
		/// Gets the state that determines the user is able to contribute or not
		/// </summary>
		/// <param name="context"></param>
		/// <param name="serviceName">The name of the service</param>
		/// <param name="objectName">The name of the service's object</param>
		/// <param name="systemID">The identity of the business system</param>
		/// <param name="entityInfo">The identity of a specified business repository entity (means a business content-type at run-time) or type-name of an entity definition</param>
		/// <param name="objectID">The identity of the object</param>
		/// <param name="cancellationToken">The cancellation token</param>
		/// <returns></returns>
		public static Task<bool> CanContributeAsync(this HttpContext context, string serviceName, string objectName, string systemID, string entityInfo, string objectID, CancellationToken cancellationToken = default)
			=> context != null
				? Router.GetService(serviceName).CanContributeAsync(context.GetUser(), objectName, systemID, entityInfo, objectID, cancellationToken)
				: Task.FromResult(false);

		/// <summary>
		/// Gets the state that determines the user is able to view or not
		/// </summary>
		/// <param name="context"></param>
		/// <param name="serviceName">The name of the service</param>
		/// <param name="objectName">The name of the service's object</param>
		/// <param name="systemID">The identity of the business system</param>
		/// <param name="entityInfo">The identity of a specified business repository entity (means a business content-type at run-time) or type-name of an entity definition</param>
		/// <param name="objectID">The identity of the object</param>
		/// <param name="cancellationToken">The cancellation token</param>
		/// <returns></returns>
		public static Task<bool> CanViewAsync(this HttpContext context, string serviceName, string objectName, string systemID, string entityInfo, string objectID, CancellationToken cancellationToken = default)
			=> context != null
				? Router.GetService(serviceName).CanViewAsync(context.GetUser(), objectName, systemID, entityInfo, objectID, cancellationToken)
				: Task.FromResult(false);

		/// <summary>
		/// Gets the state that determines the user is able to download or not
		/// </summary>
		/// <param name="context"></param>
		/// <param name="serviceName">The name of the service</param>
		/// <param name="objectName">The name of the service's object</param>
		/// <param name="systemID">The identity of the business system</param>
		/// <param name="entityInfo">The identity of a specified business repository entity (means a business content-type at run-time) or type-name of an entity definition</param>
		/// <param name="objectID">The identity of the object</param>
		/// <param name="cancellationToken">The cancellation token</param>
		/// <returns></returns>
		public static Task<bool> CanDownloadAsync(this HttpContext context, string serviceName, string objectName, string systemID, string entityInfo, string objectID, CancellationToken cancellationToken = default)
			=> context != null
				? Router.GetService(serviceName).CanDownloadAsync(context.GetUser(), objectName, systemID, entityInfo, objectID, cancellationToken)
				: Task.FromResult(false);
		#endregion

		#region Error handling
		/// <summary>
		/// Writes an error exception as JSON to output with status code
		/// </summary>
		/// <param name="context"></param>
		/// <param name="logger"></param>
		/// <param name="exception"></param>
		/// <param name="requestInfo"></param>
		/// <param name="message"></param>
		/// <param name="writeLogs"></param>
		/// <param name="logsObjectName"></param>
		public static void WriteError(this HttpContext context, ILogger logger, Exception exception, RequestInfo requestInfo = null, string message = null, bool writeLogs = true, string logsObjectName = null)
		{
			// prepare
			var code = exception != null ? exception.GetHttpStatusCode() : 500;
			message = message ?? exception?.Message ?? "Unknown error";
			var type = exception?.GetTypeName(true) ?? "UnknownException";
			var correlationID = requestInfo?.CorrelationID ?? context.GetCorrelationID();
			JArray stacks = null;

			if (exception is WampException wampException)
			{
				var details = wampException.GetDetails(requestInfo);
				code = details.Code;
				message = details.Message;
				type = details.Type;
				var stack = details.Stack;
				var inner = details.InnerException;

				if (Global.IsDebugStacksEnabled & !string.IsNullOrWhiteSpace(stack))
				{
					stacks = new JArray { stack, $"{exception.Message} [{exception.GetType()}] {exception.StackTrace}" };
					while (inner != null)
					{
						stacks.Add($"{inner.Message} [{inner.GetType()}] {inner.StackTrace}");
						inner = inner.InnerException;
					}
				}

				if (writeLogs)
				{
					var logs = new List<string> { $"[{type}]: {message}" };
					stack = "";
					if (requestInfo != null)
						stack += "\r\n" + "==> Request: " + requestInfo.ToJson().ToString(Global.IsDebugStacksEnabled ? Formatting.Indented : Formatting.None);

					var jsonException = details.InnerJSON;
					if (jsonException != null)
						stack += "\r\n" + "==> Response: " + jsonException.ToString(Global.IsDebugStacksEnabled ? Formatting.Indented : Formatting.None);

					if (exception != null)
					{
						stack += "\r\n" + "==> StackTrace: " + exception.StackTrace;
						var counter = 0;
						var innerException = exception.InnerException;
						while (innerException != null)
						{
							counter++;
							stack += "\r\n" + $"-------- Inner ({counter}) ----------------------------------"
								+ $"> Message: {innerException.Message}\r\n"
								+ $"> Type: {innerException.GetType()}\r\n"
								+ innerException.StackTrace;
							innerException = innerException.InnerException;
						}
					}
					context.WriteLogs(logger, logsObjectName ?? requestInfo?.ObjectName, logs, exception, Global.ServiceName, LogLevel.Error, correlationID);
				}
			}

			else
			{
				stacks = Global.IsDebugStacksEnabled ? exception?.GetStacks() : null;
				if (writeLogs && exception != null)
					context.WriteLogs(logger, logsObjectName ?? requestInfo?.ObjectName, new List<string>
					{
						message,
						$"Request: {requestInfo?.ToString(Global.IsDebugStacksEnabled ? Formatting.Indented : Formatting.None) ?? "None"}"
					}, exception, Global.ServiceName, LogLevel.Error, correlationID);
			}

			// show error
			context.WriteError(code, message, type, correlationID, stacks);
		}

		/// <summary>
		/// Writes an error exception as JSON to output with status code
		/// </summary>
		/// <param name="context"></param>
		/// <param name="exception"></param>
		/// <param name="requestInfo"></param>
		/// <param name="message"></param>
		/// <param name="writeLogs"></param>
		/// <param name="logsObjectName"></param>
		public static void WriteError(this HttpContext context, Exception exception, RequestInfo requestInfo = null, string message = null, bool writeLogs = true, string logsObjectName = null)
			=> context.WriteError(Global.Logger, exception, requestInfo, message, writeLogs, logsObjectName);

		/// <summary>
		/// Writes an error exception as JSON to output with status code
		/// </summary>
		/// <param name="context"></param>
		/// <param name="exception"></param>
		/// <param name="requestInfo"></param>
		/// <param name="logsObjectName"></param>
		public static void WriteError(this HttpContext context, Exception exception, RequestInfo requestInfo, string logsObjectName)
			=> context.WriteError(Global.Logger, exception, requestInfo, null, true, logsObjectName);

		/// <summary>
		/// Waits on attempt
		/// </summary>
		/// <param name="context"></param>
		/// <returns></returns>
		public static async Task WaitOnAttemptedAsync(this HttpContext context)
		{
			var cacheKey = $"Attempt#{context.GetRemoteIPAddress()}";
			var attempt = await Global.Cache.ExistsAsync(cacheKey, Global.CancellationToken).ConfigureAwait(false)
				? await Global.Cache.GetAsync<int>(cacheKey, Global.CancellationToken).ConfigureAwait(false) + 1
				: 1;
			await Task.WhenAll
			(
				Task.Delay(UtilityService.GetRandomNumber(456, 789) + ((attempt - 1) * 5678)),
				Global.Cache.SetAsync(cacheKey, attempt, 13, Global.CancellationToken)
			).ConfigureAwait(false);
		}
		#endregion

		#region Static files
		/// <summary>
		/// Gets the content of a static file
		/// </summary>
		/// <param name="fileInfo"></param>
		/// <returns></returns>
		public static async Task<byte[]> GetStaticFileContentAsync(this FileInfo fileInfo, CancellationToken cancellationToken = default)
			=> fileInfo == null || !fileInfo.Exists
				? throw new FileNotFoundException()
				: fileInfo.GetMimeType().IsEndsWith("json")
					? JToken.Parse((await fileInfo.ReadAsTextAsync(cancellationToken).ConfigureAwait(false)).Replace("\r", "").Replace("\t", "")).ToBytes(Formatting.Indented)
					: await fileInfo.ReadAsBinaryAsync(cancellationToken).ConfigureAwait(false);

		/// <summary>
		/// Gets the content of a static file
		/// </summary>
		/// <param name="filePath"></param>
		/// <returns></returns>
		public static Task<byte[]> GetStaticFileContentAsync(string filePath, CancellationToken cancellationToken = default)
			=> Global.GetStaticFileContentAsync(new FileInfo(filePath), cancellationToken);

		/// <summary>
		/// Gets the full path of a static file
		/// </summary>
		/// <param name="pathSegments"></param>
		/// <returns></returns>
		public static string GetStaticFilePath(string[] pathSegments)
		{
			var filePath = pathSegments.First().IsEquals("statics")
				? UtilityService.GetAppSetting("Path:Statics", $"{Global.RootPath}/data-files/statics")
				: Global.RootPath;
			filePath += ("/" + pathSegments.Join("/")).Replace("//", "/").Replace(@"\", "/").Replace('/', Path.DirectorySeparatorChar);
			return pathSegments.First().IsEquals("statics")
				? filePath.Replace($"{Path.DirectorySeparatorChar}statics{Path.DirectorySeparatorChar}statics{Path.DirectorySeparatorChar}", $"{Path.DirectorySeparatorChar}statics{Path.DirectorySeparatorChar}")
				: filePath;
		}

		/// <summary>
		/// Processes the request of static file
		/// </summary>
		/// <param name="context"></param>
		/// <param name="fileInfo"></param>
		/// <returns></returns>
		public static async Task ProcessStaticFileRequestAsync(this HttpContext context, FileInfo fileInfo)
		{
			var requestURI = context.GetRequestUri();
			try
			{
				// check existed
				if (fileInfo == null || !fileInfo.Exists)
				{
					if (Global.IsDebugLogEnabled)
						await context.WriteLogsAsync("Http.Statics", $"The requested file is not found ({requestURI} => {fileInfo?.FullName ?? requestURI.GetRequestPathSegments().Join("/")})").ConfigureAwait(false);
					throw new FileNotFoundException($"Not Found [{requestURI}]");
				}

				// headers to reduce traffic
				var eTag = context.GenerateETag("vieapps");
				if (eTag.IsEquals(context.GetHeaderParameter("If-None-Match")) && context.GetHeaderParameter("If-Modified-Since") != null && fileInfo.LastWriteTimeUtc <= context.GetHeaderParameter("If-Modified-Since").FromHttpDateTime())
				{
					context.SetResponseHeaders((int)HttpStatusCode.NotModified, eTag, fileInfo.LastWriteTimeUtc.ToUnixTimestamp(), "public", context.GetCorrelationID());
					if (Global.IsDebugLogEnabled)
						await context.WriteLogsAsync("Http.Statics", $"Success response with status code 304 to reduce traffic ({requestURI} => {fileInfo.FullName} - ETag: {eTag} - Last modified: {fileInfo?.LastWriteTime.ToDTString()})").ConfigureAwait(false);
					return;
				}

				// no caching header => process the request of file
				var contentType = fileInfo.GetMimeType();
				var isText = contentType.IsStartsWith("text/") || contentType.IsEndsWith("/javascript") || contentType.IsEndsWith("/json") || contentType.IsEndsWith("+xml");
				var isReadable = isText || contentType.IsStartsWith("image/") || contentType.IsStartsWith("video/") || contentType.IsStartsWith("audio/");				
				var maxAge = 12 * 60 * 60;
				var headers = new Dictionary<string, string>
				{
					["ETag"] = eTag,
					["Content-Type"] = contentType + (isText ? "; charset=utf-8" : ""),
					["Content-Disposition"] = isReadable ? null : "attachment; filename=\"" + fileInfo.Name.UrlEncode() + "\"",
					["Cache-Control"] = context.GetHttpCacheControl(false, maxAge, maxAge, false),
					["Expires"] = DateTime.Now.AddSeconds(maxAge).ToHttpString(),
					["Last-Modified"] = fileInfo.LastWriteTime.ToHttpString(),
					["X-Cache"] = "SEND-FILE",
					["X-Node"] = Global.NodeID,
					["X-Correlation-ID"] = context.GetCorrelationID()
				};
				await context.SendFileAsync(fileInfo, headers, context.RequestAborted).ConfigureAwait(false);
				if (Global.IsDebugLogEnabled)
					await context.WriteLogsAsync("Http.Statics", $"Success response ({requestURI} => {fileInfo.FullName ?? requestURI.GetRequestPathSegments().Join("/")} [{fileInfo.Length:#,##0} bytes] - ETag: {eTag} - Last modified: {fileInfo.LastWriteTime.ToDTString()})").ConfigureAwait(false);
			}
			catch (Exception ex)
			{
				await context.WriteLogsAsync("Http.Statics", $"Failure response [{requestURI}]", ex).ConfigureAwait(false);
				context.ShowError(ex.GetHttpStatusCode(), ex.Message, ex.GetTypeName(true), context.GetCorrelationID(), ex, Global.IsDebugLogEnabled);
			}
		}

		/// <summary>
		/// Processes the request of static file
		/// </summary>
		/// <param name="context"></param>
		/// <param name="cache"></param>
		/// <returns></returns>
		public static async Task ProcessStaticFileRequestAsync(this HttpContext context, Cache cache = null)
		{
			if (context.Request.Method.IsEquals("GET"))
				try
				{
					await context.ProcessStaticFileRequestAsync(new FileInfo(Global.GetStaticFilePath(context.GetRequestUri().GetRequestPathSegments()))).ConfigureAwait(false);
				}
				catch (Exception ex)
				{
					await context.WriteLogsAsync("Http.Statics", $"Failure response [{context.GetRequestUri()}]", ex).ConfigureAwait(false);
					context.ShowError(ex.GetHttpStatusCode(), ex.Message, ex.GetTypeName(true), context.GetCorrelationID(), ex, Global.IsDebugLogEnabled);
				}
			else
				context.ShowError((int)HttpStatusCode.MethodNotAllowed, $"Method {context.Request.Method} is not allowed", "MethodNotAllowedException", context.GetCorrelationID());
		}

		/// <summary>
		/// Processes the request of favourties icon file
		/// </summary>
		/// <param name="context"></param>
		/// <returns></returns>
		public static async Task ProcessFavouritesIconFileRequestAsync(this HttpContext context)
		{
			if (context.Request.Method.IsEquals("GET"))
			{
				var filePath = UtilityService.GetAppSetting("Path:FAVIcon");
				await context.ProcessStaticFileRequestAsync(string.IsNullOrWhiteSpace(filePath) ? null : new FileInfo(filePath)).ConfigureAwait(false);
			}
			else
				context.ShowError((int)HttpStatusCode.MethodNotAllowed, $"Method {context.Request.Method} is not allowed", "MethodNotAllowedException", context.GetCorrelationID());
		}
		#endregion

		#region Update messages
		/// <summary>
		/// Publishs an update message
		/// </summary>
		/// <param name="message"></param>
		/// <param name="logger"></param>
		/// <returns></returns>
		public static async Task PublishAsync(this UpdateMessage message, ILogger logger = null, string objectName = null)
		{
			try
			{
				await message.SendAsync().ConfigureAwait(false);
				if (Global.IsDebugResultsEnabled)
					await Global.WriteLogsAsync(logger ?? Global.Logger, objectName ?? "Http.APIs", $"Successfully send an update message {message.ToJson().ToString(Global.IsDebugLogEnabled ? Formatting.Indented : Formatting.None)}").ConfigureAwait(false);
			}
			catch (Exception ex)
			{
				await Global.WriteLogsAsync(logger ?? Global.Logger, objectName ?? "Http.APIs", $"Failure send an update message: {ex.Message} => {message.ToJson().ToString(Formatting.Indented)}", ex).ConfigureAwait(false);
			}
		}

		/// <summary>
		/// Publishs a collection of update messages
		/// </summary>
		/// <param name="messages"></param>
		/// <param name="logger"></param>
		/// <returns></returns>
		public static async Task PublishAsync(this List<BaseMessage> messages, string deviceID, string excludedDeviceID, ILogger logger = null, string objectName = null)
		{
			try
			{
				await messages.SendAsync(deviceID, excludedDeviceID).ConfigureAwait(false);
				if (Global.IsDebugResultsEnabled)
					await Global.WriteLogsAsync(logger ?? Global.Logger, objectName ?? "Http.APIs", $"Successfully send a collection of update messages\r\n\t{messages.Select(message => message.ToJson().ToString(Formatting.None)).Join("\r\n\t")}").ConfigureAwait(false);
			}
			catch (Exception ex)
			{
				await Global.WriteLogsAsync(logger ?? Global.Logger, objectName ?? "Http.APIs", $"Failure send a collection of update messages: {ex.Message}", ex).ConfigureAwait(false);
			}
		}
		#endregion

		#region Push communicate messages
		/// <summary>
		/// Publishs an inter-communicate message
		/// </summary>
		/// <param name="message"></param>
		/// <param name="logger"></param>
		/// <returns></returns>
		public static async Task PublishAsync(this CommunicateMessage message, ILogger logger = null, string objectName = null)
		{
			try
			{
				await message.SendAsync().ConfigureAwait(false);
				if (Global.IsDebugResultsEnabled)
					await Global.WriteLogsAsync(logger ?? Global.Logger, objectName ?? "Http.APIs", $"Successfully send an inter-communicate message: {message.ToJson().ToString(Global.IsDebugLogEnabled ? Formatting.Indented : Formatting.None)}").ConfigureAwait(false);
			}
			catch (Exception ex)
			{
				await Global.WriteLogsAsync(logger ?? Global.Logger, objectName ?? "Http.APIs", $"Failure send an inter-communicate message: {ex.Message}", ex).ConfigureAwait(false);
			}
		}

		/// <summary>
		/// Publishs a collection of inter-communicate messages
		/// </summary>
		/// <param name="messages"></param>
		/// <param name="logger"></param>
		/// <returns></returns>
		public static async Task PublishAsync(this List<CommunicateMessage> messages, ILogger logger = null, string objectName = null)
		{
			try
			{
				await messages.SendAsync().ConfigureAwait(false);
				if (Global.IsDebugResultsEnabled)
					await Global.WriteLogsAsync(logger ?? Global.Logger, objectName ?? "Http.APIs", $"Successfully send a collection of inter-communicate messages\r\n\t{messages.Select(message => message.ToJson().ToString(Formatting.None)).Join("\r\n\t")}").ConfigureAwait(false);
			}
			catch (Exception ex)
			{
				await Global.WriteLogsAsync(logger ?? Global.Logger, objectName ?? "Http.APIs", $"Failure send a collection of inter-communicate messages: {ex.Message}", ex).ConfigureAwait(false);
			}
		}
		#endregion

		#region Event Stream
		/// <summary>
		/// Gets a value indicating whether the request is an Event Stream (Server Sent Event) establishment request.
		/// </summary>
		/// <param name="context"></param>
		/// <returns></returns>
		public static bool IsEventStreamRequest(this HttpContext context)
		{
			var accept = context.GetHeaderParameter("Accept");
			return accept != null && accept.IsContains("text/event-stream");
		}

		/// <summary>
		/// Initializes the response as Event Stream (Server Sent Event)
		/// </summary>
		/// <param name="context"></param>
		/// <param name="headers"></param>
		/// <returns></returns>
		public static Task InitializeEventStreamAsync(this HttpContext context, Dictionary<string, string> headers = null)
		{
			context.SetResponseHeaders((int)HttpStatusCode.OK, new Dictionary<string, string>(headers ?? new Dictionary<string, string>(), StringComparer.OrdinalIgnoreCase)
			{
				["Content-Type"] = "text/event-stream",
				["Access-Control-Allow-Origin"] = "*",
				["X-Node"] = Global.NodeID,
				["X-Correlation-ID"] = context.GetCorrelationID()
			});
			return context.FlushAsync(context.RequestAborted);
		}

		/// <summary>
		/// Pushs a event message to connected stream
		/// </summary>
		/// <param name="context"></param>
		/// <param name="data">The string that presents data of the event message</param>
		/// <param name="id">The string that presents identity of the event message</param>
		/// <param name="name">The string that presents type of the event message</param>
		/// <param name="retry">The number that presents time (in miniseconds) that the connected client will be waited before retrying</param>
		/// <returns></returns>
		public static async Task PushEventMessageAsync(this HttpContext context, string data, string id = null, string name = null, int retry = 0)
		{
			var message = $"{(string.IsNullOrWhiteSpace(id) ? "" : $"id: {id}\n")}{(string.IsNullOrWhiteSpace(name) ? "" : $"event: {name}\n")}{(retry < 1 ? "" : $"retry: {retry}\n")}data: {data}\n\n";
			await context.WritesAsync(message, context.RequestAborted).ConfigureAwait(false);
			await context.FlushAsync(context.RequestAborted).ConfigureAwait(false);
		}
		#endregion

		#region Register/Unregister services
		/// <summary>
		/// Sends service information to API Gateway
		/// </summary>
		/// <param name="available"></param>
		/// <param name="running"></param>
		/// <param name="objectNameForLogging"></param>
		/// <param name="addHttpSuffix"></param>
		/// <returns></returns>
		public static async Task SendServiceInfoAsync(bool available, bool running, string objectNameForLogging = null, bool addHttpSuffix = true)
		{
			try
			{
				await Extensions.SendServiceInfoAsync($"{Global.ServiceName}{(addHttpSuffix ? ".HTTP" : "")}", new[] { $"/controller-id:{Environment.MachineName.ToLower()}.services.http" }, running, available, Global.CancellationToken).ConfigureAwait(false);
			}
			catch (Exception ex)
			{
				await Global.WriteLogsAsync(Global.Logger, objectNameForLogging ?? "Http.APIs", $"Failure send the service info to API Gateway => {ex.Message}", ex).ConfigureAwait(false);
			}
		}

		/// <summary>
		/// Sends service information to API Gateway
		/// </summary>
		/// <returns></returns>
		public static Task SendServiceInfoAsync(string objectNameForLogging = null, bool addHttpSuffix = true)
			=> Global.SendServiceInfoAsync(true, true, objectNameForLogging, addHttpSuffix);

		/// <summary>
		/// Registers the service with API Gateway
		/// </summary>
		/// <returns></returns>
		public static Task RegisterServiceAsync(string objectNameForLogging = null, bool addHttpSuffix = true)
			=> Global.SendServiceInfoAsync(objectNameForLogging, addHttpSuffix);

		/// <summary>
		/// Registers the service with API Gateway
		/// </summary>
		/// <returns></returns>
		public static void RegisterService(string objectNameForLogging = null, bool addHttpSuffix = true)
			=> Global.RegisterServiceAsync(objectNameForLogging, addHttpSuffix).Execute(ex => Global.Logger.LogError($"Error occurred while registering the service => {ex.Message}", ex));

		/// <summary>
		/// Unregisters the service with API Gateway
		/// </summary>
		/// <returns></returns>
		public static Task UnregisterServiceAsync(string objectNameForLogging = null, bool addHttpSuffix = true)
			=> Global.SendServiceInfoAsync(false, false, objectNameForLogging, addHttpSuffix);

		/// <summary>
		/// Unregisters the service with API Gateway
		/// </summary>
		/// <returns></returns>
		public static void UnregisterService(string objectNameForLogging = null, bool addHttpSuffix = true)
			=> Global.UnregisterServiceAsync(objectNameForLogging, addHttpSuffix).Execute(true);
		#endregion

		#region Connect/Disconnect (API Gateway Router)
		/// <summary>
		/// Connects to the API Gateway with default settings
		/// </summary>
		/// <param name="onIncomingConnectionEstablished">The action to fire when the incoming connection is established</param>
		/// <param name="onOutgoingConnectionEstablished">The action to fire when the outgoing connection is established</param>
		/// <param name="onBackupConnectionEstablished">The action to fire when the backup connection is established</param>
		/// <param name="cancellationToken">The cancellation token</param>
		/// <returns></returns>
		public static async Task ConnectAsync(Action<object, WampSessionCreatedEventArgs> onIncomingConnectionEstablished, Action<object, WampSessionCreatedEventArgs> onOutgoingConnectionEstablished, Action<object, WampSessionCreatedEventArgs> onBackupConnectionEstablished, CancellationToken cancellationToken)
		{
			using (var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, Global.CancellationToken))
			await Router.ConnectAsync
			(
				// incoming - on connection established
				(sender, arguments) =>
				{
					Global.WriteLogs("Router", $"The API Gateway incoming channel was established - Session ID: {arguments.SessionId}");
					Router.IncomingChannel.Update(arguments.SessionId, Global.ServiceName, $"Incoming: services.{Global.ServiceName.ToLower()}.http @ {Global.NodeID}", Global.Logger);
					if (!Router.GotBackupRouter())
					{
						Global.CacheUpdater?.Dispose();
						Global.CacheUpdater = Router.IncomingChannel.AssignProcessL1CacheRequest(Global.Cache, $"{Global.ServiceName}.HTTP", Global.NodeID);
						Global.Cache.AssignSendL1CacheRequest($"{Global.ServiceName}.HTTP", Global.NodeID);
					}
					Global.GatewayCommunicator?.Dispose();
					Global.GatewayCommunicator = Router.IncomingChannel.Subscribe<CommunicateMessage>("messages.services.apigateway", message => Global.ProcessGatewayMessage(message));
					Global.WriteLogs("Router", $"The global communicator of API Gateway was subscribed...");
					onIncomingConnectionEstablished?.Invoke(sender, arguments);
				},
				// incoming - on connection broken
				(sender, arguments) =>
				{
					var mode = Router.ChannelsAreClosedBySystem || (arguments.CloseType.Equals(SessionCloseType.Goodbye) && "wamp.close.normal".IsEquals(arguments.Reason)) ? "closed" : "broken";
					Global.WriteLogs("Router", $"The API Gateway incoming channel was {mode} - {arguments.CloseType} ({(string.IsNullOrWhiteSpace(arguments.Reason) ? "Unknown" : arguments.Reason)})");
				},
				// incoming - on connection error
				(sender, arguments) => Global.WriteLogs("Router", $"Got an unexpected error of the API Gateway incoming channel => {arguments.Exception.Message}", arguments.Exception),
				// outgoing - on connection established
				(sender, arguments) =>
				{
					Global.WriteLogs("Router", $"The API Gateway outgoing channel was established - Session ID: {arguments.SessionId}");
					Router.OutgoingChannel.Update(arguments.SessionId, Global.ServiceName, $"Outgoing: services.{Global.ServiceName.ToLower()}.http @ {Global.NodeID}", Global.Logger);
					onOutgoingConnectionEstablished?.Invoke(sender, arguments);
				},
				// outgoing - on connection broken
				(sender, arguments) =>
				{
					var mode = Router.ChannelsAreClosedBySystem || (arguments.CloseType.Equals(SessionCloseType.Goodbye) && "wamp.close.normal".IsEquals(arguments.Reason)) ? "closed" : "broken";
					Global.WriteLogs("Router", $"The API Gateway outgoing channel was {mode} - {arguments.CloseType} ({(string.IsNullOrWhiteSpace(arguments.Reason) ? "Unknown" : arguments.Reason)})");
				},
				// outgoing - on connection error
				(sender, arguments) => Global.WriteLogs("Router", $"Got an unexpected error of the API Gateway outgoing channel => {arguments.Exception.Message}", arguments.Exception),
				// backup - on connection established
				(sender, arguments) =>
				{
					Global.WriteLogs("Router", $"The API Gateway backup channel was established - Session ID: {arguments.SessionId}");
					Router.BackupChannel.Update(arguments.SessionId, Global.ServiceName, $"Backup: services.{Global.ServiceName.ToLower()}.http @ {Global.NodeID}", Global.Logger, true);
					Global.CacheUpdater?.Dispose();
					Global.CacheUpdater = Router.BackupChannel.AssignProcessL1CacheRequest(Global.Cache, $"{Global.ServiceName}.HTTP", Global.NodeID);
					Global.Cache.AssignSendL1CacheRequest($"{Global.ServiceName}.HTTP", Global.NodeID, true);
					onBackupConnectionEstablished?.Invoke(sender, arguments);
				},
				// backup - on connection broken
				(sender, arguments) =>
				{
					var mode = Router.ChannelsAreClosedBySystem || (arguments.CloseType.Equals(SessionCloseType.Goodbye) && "wamp.close.normal".IsEquals(arguments.Reason)) ? "closed" : "broken";
					Global.WriteLogs("Router", $"The API Gateway backup channel was {mode} - {arguments.CloseType} ({(string.IsNullOrWhiteSpace(arguments.Reason) ? "Unknown" : arguments.Reason)})");
				},
				// backup - on connection error
				(sender, arguments) => Global.WriteLogs("Router", $"Got an unexpected error of the API Gateway backup channel => {arguments.Exception.Message}", arguments.Exception),
				cts.Token,
				exception => Global.WriteLogs("Router", $"Error occurred while connecting to API Gateway Router => {exception.Message}", exception)
			).ConfigureAwait(false);
		}
		/// <summary>
		/// Connects to the API Gateway with default settings
		/// </summary>
		/// <param name="onIncomingConnectionEstablished">The action to fire when the incoming connection is established</param>
		/// <param name="onOutgoingConnectionEstablished">The action to fire when the outgoing connection is established</param>
		/// <param name="cancellationToken">The cancellation token</param>
		/// <returns></returns>
		public static Task ConnectAsync(Action<object, WampSessionCreatedEventArgs> onIncomingConnectionEstablished = null, Action<object, WampSessionCreatedEventArgs> onOutgoingConnectionEstablished = null, CancellationToken cancellationToken = default)
			=> Global.ConnectAsync(onIncomingConnectionEstablished, onOutgoingConnectionEstablished, null, cancellationToken);

		static async Task ConnectAsync(Action<object, WampSessionCreatedEventArgs> onIncomingConnectionEstablished, Action<object, WampSessionCreatedEventArgs> onOutgoingConnectionEstablished, Action<object, WampSessionCreatedEventArgs> onBackupConnectionEstablished, int waitingTimes, Action<Exception> onTimeout, Action<Exception> onError)
		{
			using (var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(waitingTimes > 0 ? waitingTimes : 6789)))
				try
				{
					await Global.ConnectAsync(onIncomingConnectionEstablished, onOutgoingConnectionEstablished, onBackupConnectionEstablished, cts.Token).ConfigureAwait(false);
				}
				catch (OperationCanceledException ex)
				{
					Global.WriteLogs(UtilityService.NewUUID, $"Canceled => {ex.Message}", ex);
					if (cts.IsCancellationRequested)
						onTimeout?.Invoke(ex);
					else
						onError?.Invoke(ex);
				}
				catch (Exception ex)
				{
					Global.WriteLogs(UtilityService.NewUUID, $"Error => {ex.Message}", ex);
					onError?.Invoke(ex);
				}
		}

		/// <summary>
		/// Connects to the API Gateway with default settings
		/// </summary>
		/// <param name="onIncomingConnectionEstablished">The action to fire when the incoming connection is established</param>
		/// <param name="onOutgoingConnectionEstablished">The action to fire when the outgoing connection is established</param>
		/// <param name="onBackupConnectionEstablished">The action to fire when the backup connection is established</param>
		/// <param name="waitingTimes">The miliseconds for waiting for connected</param>
		/// <param name="onTimeout">The action to fire when time-out</param>
		/// <param name="onError">The action to fire when got any error (except time-out)</param>
		public static void Connect(Action<object, WampSessionCreatedEventArgs> onIncomingConnectionEstablished, Action<object, WampSessionCreatedEventArgs> onOutgoingConnectionEstablished, Action<object, WampSessionCreatedEventArgs> onBackupConnectionEstablished, int waitingTimes = 6789, Action<Exception> onTimeout = null, Action<Exception> onError = null)
			=> Global.ConnectAsync(onIncomingConnectionEstablished, onOutgoingConnectionEstablished, onBackupConnectionEstablished, waitingTimes, onTimeout, onError).Execute();

		/// <summary>
		/// Connects to the API Gateway with default settings
		/// </summary>
		/// <param name="onIncomingConnectionEstablished">The action to fire when the incoming connection is established</param>
		/// <param name="onOutgoingConnectionEstablished">The action to fire when the outgoing connection is established</param>
		/// <param name="waitingTimes">The miliseconds for waiting for connected</param>
		/// <param name="onTimeout">The action to fire when time-out</param>
		/// <param name="onError">The action to fire when got any error (except time-out)</param>
		public static void Connect(Action<object, WampSessionCreatedEventArgs> onIncomingConnectionEstablished = null, Action<object, WampSessionCreatedEventArgs> onOutgoingConnectionEstablished = null, int waitingTimes = 6789, Action<Exception> onTimeout = null, Action<Exception> onError = null)
			=> Global.Connect(onIncomingConnectionEstablished, onOutgoingConnectionEstablished, null, waitingTimes, onTimeout, onError);

		/// <summary>
		/// Disconnects from API Gateway (means close all WAMP channels)
		/// </summary>
		/// <param name="message">The message to send to API Gateway Router before closing the channel</param>
		/// <param name="onError">The action to run when got any error</param>
		public static Task DisconnectAsync(string message = null, Action<Exception> onError = null)
		{
			Global.CancellationTokenSource.Cancel();
			Global.PrimaryInterCommunicateMessageUpdater?.Dispose();
			Global.PrimaryInterCommunicateMessageUpdater = null;
			Global.SecondaryInterCommunicateMessageUpdater?.Dispose();
			Global.SecondaryInterCommunicateMessageUpdater = null;
			Global.CacheUpdater?.Dispose();
			Global.CacheUpdater = null;
			Global.GatewayCommunicator?.Dispose();
			Global.GatewayCommunicator = null;
			Global.CancellationTokenSource.Dispose();
			return Router.DisconnectAsync(message, onError);
		}

		/// <summary>
		/// Disconnects from API Gateway Router (means close all WAMP channels)
		/// </summary>
		/// <param name="message">The message to send to API Gateway Router before closing the channel</param>
		/// <param name="onError">The action to run when got any error</param>
		public static void Disconnect(string message = null, Action<Exception> onError = null)
			=> Global.DisconnectAsync(message, onError).Execute(true);
		#endregion

		#region Statistics & Monitors
		/// <summary>
		/// Gets the statistics
		/// </summary>
		public static ServiceStatistics Statistics { get; internal set; }

		/// <summary>
		/// Gets the gate for calling RPC
		/// </summary>
		public static RouterRpcGate RpcGate { get; internal set; }

		/// <summary>
		/// Gets or set the state to monitor the system
		/// </summary>
		public static bool Monitor { get; set; } = false;

		/// <summary>
		/// Gets or set the state to monitor the caching status
		/// </summary>
		public static bool MonitorCache { get; set; } = true;

		/// <summary>
		/// Gets or sets the interval (seconds) for monitoring
		/// </summary>
		public static int MonitorInterval { get; set; }

		/// <summary>
		/// Gets or set the last-time of monitoring step
		/// </summary>
		public static DateTime MonitorLastTime { get; set; }

		/// <summary>
		/// Gets or set the last-time of processor
		/// </summary>
		public static TimeSpan MonitorLastTotalProcessorTime { get; set; }

		/// <summary>
		/// Gets the file path that store the log of monitoring information
		/// </summary>
		public static string MonitorLogFilePath { get; set; }

		/// <summary>
		/// Gets the state to write monitoring logs into file
		/// </summary>
		public static bool WriteMonitorLogIntoFile { get; set; } = false;

		/// <summary>
		/// Starts monitor the system
		/// </summary>
		/// <param name="logPath"></param>
		public static void StartMonitor(string logPath)
		{
			ThreadPool.GetMaxThreads(out var maxWorker, out var maxIO);
			ThreadPool.GetMinThreads(out var minWorker, out var minIO);
			Global.Logger.LogInformation($"ThreadPool - Workers: {minWorker:###,##0} / {maxWorker:###,##0} - Async IO: {minIO:###,##0} / {maxIO:###,##0}");

			if (Global.Monitor && !string.IsNullOrWhiteSpace(logPath) && Directory.Exists(logPath))
			{
				Global.MonitorLogFilePath = Path.Combine(logPath, $"{Global.ServiceName.ToLower()}.http.{Process.GetCurrentProcess().Id}");
				Global.Logger.LogInformation($"Start to monitor the service => {Global.MonitorLogFilePath}-yyyyMMddHH-monitor.txt");

				if (!Int32.TryParse(UtilityService.GetAppSetting($"{Global.ServiceName}:Monitor:Cache:Ping:Warn"), out var warnPing) || warnPing < 0)
					warnPing = 0;
				if (!Int32.TryParse(UtilityService.GetAppSetting($"{Global.ServiceName}:Monitor:Cache:Ping:Critical"), out var criticalPing) || criticalPing < 0)
					criticalPing = 0;
				if (!Int32.TryParse(UtilityService.GetAppSetting($"{Global.ServiceName}:Monitor:Cache:QueueSize:Warn"), out var warnQS) || warnQS < 0)
					warnQS = 0;
				if (!Int32.TryParse(UtilityService.GetAppSetting($"{Global.ServiceName}:Monitor:Cache:QueueSize:Critical"), out var criticalQS) || criticalQS < 0)
					criticalQS = 0;

				Global.Cache.StartMonitor
				(
					(msg, details) => Global.OnMonitor(msg, details),
					(msg, _, ex) => Global.OnMonitor(msg, ("", 0, 0, 0), ex),
					(msg, _) => Global.OnMonitor(msg, ("", 0, 0, 0)),
					(msg, _, ex) => Global.OnMonitor(msg, ("", 0, 0, 0), ex),
					Global.MonitorInterval * 1000, warnPing, criticalPing, warnQS, criticalQS, Global.CancellationToken
				);
				Global.Statistics.WindowSize = Global.MonitorInterval > 0 ? Global.MonitorInterval * 1000 : 5000;
			}
		}

		/// <summary>
		/// Stops the monitor
		/// </summary>
		public static void StopMonitor()
		{
			try
			{
				Global.Cache.StopMonitor();
			}
			catch { }
		}

		internal static void OnMonitor(string message, (string Status, long Total, long Interactive, long PingMilliseconds) state, Exception ex = null)
		{
			var (pid, cpuUsage, memoryUsage, lastTotalProcessorTime, now) = Process.GetCurrentProcess().GetRuntimeInfo(Global.MonitorLastTotalProcessorTime, Global.MonitorLastTime);
			var nowLocal = now.ToLocalTime();
			var elapsedSeconds = (now - Global.MonitorLastTime).TotalSeconds;

			Global.MonitorLastTotalProcessorTime = lastTotalProcessorTime;
			Global.MonitorLastTime = now;

			var logs = $"HTTP {Global.ServiceName} @ {Global.NodeID} - PID: {pid} - {nowLocal:HH:mm:ss} -----\r\n";
			var writeLogsIntoFile = Global.WriteMonitorLogIntoFile;
			if (string.IsNullOrWhiteSpace(state.Status))
			{
				writeLogsIntoFile = true;
				logs += message;
				if (ex != null)
					logs += "\r\n" + ex.Message + " [" + ex.GetTypeName(true) + "]" + "\r\n" + "Stack: " + ex.GetStack(false);
			}
			else
			{
				ThreadPool.GetAvailableThreads(out var availableWorkers, out var availableIO);
				ThreadPool.GetMaxThreads(out var maxWorkers, out var maxIO);
				var currentWorkers = maxWorkers - availableWorkers;
				var currentIO = maxIO - availableIO;
				var requestsRate = Global.Statistics.GetRequestsRate(elapsedSeconds);
				var useL1Cache = Global.Cache.UseL1Cache;
				var cacheProvider = Global.Cache.Provider;
				var cacheL1HitRatio = Global.Statistics.GetCacheL1HitRatio();
				var cacheL1MissRatio = Global.Statistics.GetCacheL1MissRatio();
				var cacheL1BypassRatio = Global.Statistics.GetCacheL1BypassRatio();
				var cacheL2HitRatio = Global.Statistics.GetCacheL2HitRatio();
				var cacheL2MissRatio = Global.Statistics.GetCacheL2MissRatio();
				var cacheL2BypassRatio = Global.Statistics.GetCacheL2BypassRatio();
				var rpcRejectedRate = Global.Statistics.GetRpcRejectedRate(elapsedSeconds);
				var rpcEnteredRate = Global.Statistics.GetRpcEnteredRate(elapsedSeconds);
				var rpcCompletedRate = Global.Statistics.GetRpcCompletedRate(elapsedSeconds);
				var rpcRejectedTotalRate = Global.Statistics.GetRpcRejectedTotalRate(elapsedSeconds);
				var rpcEnteredTotalRate = Global.Statistics.GetRpcEnteredTotalRate(elapsedSeconds);
				var rpcCompletedTotalRate = Global.Statistics.GetRpcCompletedTotalRate(elapsedSeconds);

				new CommunicateMessage("APIGateway")
				{
					Type = "Service#Statistics",
					Data = new StatisticMessage
					{
						UseL1Cache = useL1Cache,
						Time = nowLocal,
						ServiceName = Global.ServiceName,
						NodeID = Global.NodeID,
						CpuUsage = cpuUsage,
						MemoryUsage = memoryUsage,
						ThreadPoolWorkers = currentWorkers,
						ThreadPoolAsyncIO = currentIO,
						ThreadPoolMaxWorkers = maxWorkers,
						ThreadPoolMaxAsyncIO = maxIO,
						RequestsTotal = Global.Statistics.RequestsTotal,
						RequestsInFlight = Global.Statistics.RequestsInFlight,
						RequestsRate = requestsRate,
						CacheProvider = cacheProvider,
						CacheStatus = state.Status,
						CacheTotalQueue = state.Total,
						CacheInteractiveQueue = state.Interactive,
						CachePingMilliseconds = state.PingMilliseconds,
						CacheL1Hit304 = Global.Statistics.CacheL1Hit304Count,
						CacheL1Hit200 = Global.Statistics.CacheL1Hit200Count,
						CacheL1Miss = Global.Statistics.CacheL1MissCount,
						CacheL1Bypass = Global.Statistics.CacheL1BypassCount,
						CacheL1HitRatio = cacheL1HitRatio,
						CacheL1MissRatio = cacheL1MissRatio,
						CacheL1BypassRatio = cacheL1BypassRatio,
						CacheL2Hit304 = Global.Statistics.CacheL2Hit304Count,
						CacheL2Hit200 = Global.Statistics.CacheL2Hit200Count,
						CacheL2Miss = Global.Statistics.CacheL2MissCount,
						CacheL2Bypass = Global.Statistics.CacheL2BypassCount,
						CacheL2HitRatio = cacheL2HitRatio,
						CacheL2MissRatio = cacheL2MissRatio,
						CacheL2BypassRatio = cacheL2BypassRatio,
						RpcSlotMax = Global.RpcGate.Max,
						RpcSlotCurrent = Global.RpcGate.Current,
						RpcSlotAvailable = Global.RpcGate.Available,
						RpcInFlight = Global.Statistics.RpcInFlightCount,
						RpcRejected = Global.Statistics.RpcRejectedCount,
						RpcRejectedRate = rpcRejectedRate,
						RpcEntered = Global.Statistics.RpcEnteredCount,
						RpcEnteredRate = rpcEnteredRate,
						RpcCompleted = Global.Statistics.RpcCompletedCount,
						RpcCompletedRate = rpcCompletedRate,
						RpcAverageLatency = Global.Statistics.RpcAverageLatency,
						RpcMaxLatency = Global.Statistics.RpcMaxLatency,
						RpcEnteredTotal = Global.Statistics.RpcEnteredTotalCount,
						RpcEnteredTotalRate = rpcEnteredTotalRate,
						RpcCompletedTotal = Global.Statistics.RpcCompletedTotalCount,
						RpcCompletedTotalRate = rpcCompletedTotalRate,
						RpcRejectedTotal = Global.Statistics.RpcRejectedTotalCount,
						RpcRejectedTotalRate = rpcRejectedTotalRate,
						RpcAverageLatencyTotal = Global.Statistics.RpcAverageLatencyTotal,
						RpcMaxLatencyTotal = Global.Statistics.RpcMaxLatencyTotal
					}.ToJson()
				}.Send();

				if (writeLogsIntoFile)
				{
					logs += $"Runtime Info - CPU: {cpuUsage:0.00}% | RAM: {memoryUsage:###,###,###,##0}MB | Workers: {currentWorkers:###,##0} / {maxWorkers:###,##0} | Async IO: {currentIO:###,##0} / {maxIO:###,##0}" + "\r\n"
						+ $"Requests - Rate: {requestsRate:0.00}/s | InFlight: {Global.Statistics.RequestsInFlight:###,###,###,##0} | Total: {Global.Statistics.RequestsTotal:###,###,###,##0}" + "\r\n";

					if (Global.MonitorCache)
					{
						logs += $"Cache ({cacheProvider})" + "\r\n" + $"  Status - {message}" + "\r\n";
						if (useL1Cache)
							logs += $"  L1 - Hit Ratio: {cacheL1HitRatio:0.##}% | Miss Ratio: {cacheL1MissRatio:0.##}% | Bypass Ratio: {cacheL1BypassRatio:0.##}% | Miss: {Global.Statistics.CacheL1MissCount:###,###,###,##0} | Bypass: {Global.Statistics.CacheL1BypassCount:###,###,###,##0} | 200: {Global.Statistics.CacheL1Hit200Count:###,###,###,##0} | 304: {Global.Statistics.CacheL1Hit304Count:###,###,###,##0}" + "\r\n";
						logs += "  " + (useL1Cache ? "L2" : "Stats") + $" - Hit Ratio: {cacheL2HitRatio:0.##}% | Bypass Ratio: {cacheL2BypassRatio:0.##}% | Miss Ratio: {cacheL2MissRatio:0.##}% | Miss: {Global.Statistics.CacheL2MissCount:###,###,###,##0} | Bypass: {Global.Statistics.CacheL2BypassCount:###,###,###,##0} | 200: {Global.Statistics.CacheL2Hit200Count:###,###,###,##0} | 304: {Global.Statistics.CacheL2Hit304Count:###,###,###,##0}" + "\r\n";
					}

					logs += "RPC" + "\r\n"
						+ $"  Slot - Usage: {(Global.RpcGate.Usage * 100):0.00}% | Current: {Global.RpcGate.Current:###,##0} | Available: {Global.RpcGate.Available:###,##0} | Max: {Global.RpcGate.Max:###,##0}" + "\r\n"
						+ $"  Call - In: {rpcEnteredRate:0.00}/s | Out: {rpcCompletedRate:0.00}/s | InFlight: {Global.Statistics.RpcInFlightCount:###,###,###,##0} | Rejected: {Global.Statistics.RpcRejectedCount:###,###,###,##0} | Completed: {Global.Statistics.RpcCompletedCount:###,###,###,##0} | Entered: {Global.Statistics.RpcEnteredCount:###,###,###,##0}" + "\r\n"
						+ $"  Latency - Average: {Global.Statistics.RpcAverageLatency:###,##0}ms | Max: {Global.Statistics.RpcMaxLatency:###,##0}ms";
				}
			}

			if (writeLogsIntoFile && !Global.CancellationTokenSource.IsCancellationRequested)
				(logs + "\r\n\r\n").SaveToAsync($"{Global.MonitorLogFilePath}-{nowLocal:yyyyMMddHH}-monitor.txt", Global.CancellationToken, true).Execute();
		}

		static void ProcessGatewayMessage(CommunicateMessage message)
		{
			if (message.Type.IsEquals("Statistics#Reset"))
			{
				Global.Statistics.Reset();
				Global.Logger.LogInformation("All statistic counters had been reset");
			}

			else if (message.Type.IsEquals("RpcGate#Max") || message.Type.IsEquals("RpcGate#Set"))
			{
				var service = message.Data?.Get<string>("Service") ?? Global.ServiceName;
				var nodeID = message.Data?.Get<string>("NodeID");
				var maxCapacity = message.Data != null ? message.Data.Get("MaxCapacity", message.Data.Get("Max", 0)) : 0;
				if (Global.ServiceName.IsEquals(service) && maxCapacity > 0 && (string.IsNullOrWhiteSpace(nodeID) || Global.NodeID.IsEquals(nodeID)))
				{
					Global.RpcGate.SetMaxCapacity(maxCapacity);
					Global.Logger.LogInformation($"RPC Gate's new max-capacity had been setted => {maxCapacity:###,##0}");
				}
				else
					Global.Logger.LogInformation($"Got message of RPC Gate [{service} @ {(string.IsNullOrWhiteSpace(nodeID) ? Global.NodeID : nodeID)}] => {maxCapacity:###,##0}\r\n{message.ToJson()}");
			}

			else if (message.Type.IsStartsWith("Monitor#"))
				message.UpdateMonitoringConfig();
		}

		/// <summary>
		/// Updates the monitoring configuration
		/// </summary>
		/// <param name="message"></param>
		public static void UpdateMonitoringConfig(this CommunicateMessage message, Action<string> onStart = null, System.Action onStop = null, System.Action onCompleted = null)
		{
			if (string.IsNullOrWhiteSpace(message?.Type) || !message.Type.IsStartsWith("Monitor#"))
				return;

			if (!Global.Monitor && (message.Type.IsEquals("Monitor#Enable") || message.Type.IsEquals("Monitor#Start")))
			{
				var logPath = UtilityService.GetAppSetting("Path:Logs");
				if (!string.IsNullOrWhiteSpace(logPath) && Directory.Exists(logPath))
				{
					Global.Monitor = true;
					if (onStart != null)
						onStart(logPath);
					else
						Global.StartMonitor(logPath);
				}
			}

			else if (Global.Monitor && (message.Type.IsEquals("Monitor#Disable") || message.Type.IsEquals("Monitor#Stop")))
			{
				if (onStop != null)
					onStop();
				else
					Global.StopMonitor();
				if (message.Type.IsEquals("Monitor#Disable"))
					Global.Monitor = false;
			}

			else if (message.Type.IsEquals("Monitor#Config") || message.Type.IsEquals("Monitor#Update"))
				Global.WriteMonitorLogIntoFile = message.Data.Get("WriteMonitorLogIntoFile", false);

			onCompleted?.Invoke();
		}
		#endregion

#if NETSTANDARD2_0
		/// <summary>
		/// Runs the ASP.NET Core app
		/// </summary>
		/// <typeparam name="T"></typeparam>
		/// <param name="hostBuilder"></param>
		/// <param name="args">The arguments for running</param>
		/// <param name="port">The port for listening</param>
		/// <param name="allowSynchronousIO">Allow synchronous I/O</param>
		public static void Run<T>(this IWebHostBuilder hostBuilder, string[] args = null, int port = 0, bool allowSynchronousIO = false) where T : class
		{
			// prepare the startup class
			hostBuilder.CaptureStartupErrors(true).UseStartup<T>();

			// prepare the web host
			if (Global.UseIISInProcess)
				hostBuilder.UseIIS();

			else
			{
				hostBuilder.UseKestrel(options =>
				{
					options.AddServerHeader = false;
					options.AllowSynchronousIO = allowSynchronousIO;
					options.Limits.MaxRequestBodySize = 1024 * 1024 * Global.MaxRequestBodySize;
					options.ListenAnyIP(port > IPEndPoint.MinPort && port < IPEndPoint.MaxPort ? port : Global.GetListeningPort(args));
				});
				if (Global.UseIISIntegration)
					hostBuilder.UseIISIntegration();
			}

			// environment
			Global.NodeID = Extensions.GetNodeID("true".IsEquals(UtilityService.GetAppSetting("Server:NodeID:UseAppPool")) ? $"{Environment.GetEnvironmentVariable("APP_POOL_ID")}:{AppDomain.CurrentDomain.FriendlyName}" : "");
			if (Int32.TryParse(UtilityService.GetAppSetting($"{Global.ServiceName}:ThreadPool:Workers"), out var workers) && workers > 0)
			{
				ThreadPool.GetMaxThreads(out var maxWorkers, out var _);
				if (workers > maxWorkers)
					workers = maxWorkers / 10;
				ThreadPool.SetMinThreads(workers, workers / 10);
			}

			// Router RPC Gate
			Global.RpcGate = new RouterRpcGate(Int32.TryParse(UtilityService.GetAppSetting($"{Global.ServiceName}:RpcGate:Max"), out var value) && value > 0 ? value : 500, Int32.TryParse(UtilityService.GetAppSetting($"{Global.ServiceName}:RpcGate:Timeout"), out value) && value > 0 ? value : 50);

			// statistics & monitors
			Global.Statistics = new ServiceStatistics();
			Global.Monitor = "true".IsEquals(UtilityService.GetAppSetting($"{Global.ServiceName}:Monitor"));
			Global.MonitorCache = "true".IsEquals(UtilityService.GetAppSetting($"{Global.ServiceName}:Monitor:Cache"));
			Global.MonitorInterval = Int32.TryParse(UtilityService.GetAppSetting($"{Global.ServiceName}:Monitor:Interval"), out value) && value > 0 ? value : 0;

			// build & run the app host
			using (var app = hostBuilder.Build())
			{
				Global.Cache = app.Services.GetService<ICache>() as Cache;
				app.Run();
			}
		}
#else
		/// <summary>
		/// Runs the ASP.NET Core app
		/// </summary>
		/// <typeparam name="T"></typeparam>
		/// <param name="builder"></param>
		/// <param name="args"></param>
		/// <param name="getAppConfig"></param>
		/// <param name="configAppServices"></param>
		/// <param name="configAppSettings"></param>
		/// <param name="port"></param>
		/// <param name="allowSynchronousIO"></param>
		public static void Run<T>(this WebApplicationBuilder builder, string[] args, Func<IConfiguration, T> getAppConfig, Action<T, IServiceCollection> configAppServices, Action<T, WebApplication> configAppSettings, int port = 0, bool allowSynchronousIO = false) where T : class
		{
			// prepare the startup class
			var startup = getAppConfig(builder.Configuration);
			configAppServices(startup, builder.Services);

			// prepare the web host
			if (Global.UseIISInProcess)
				builder.WebHost.UseIIS();

			else
			{
				builder.WebHost.UseKestrel(options =>
				{
					options.AddServerHeader = false;
					options.AllowSynchronousIO = allowSynchronousIO;
					options.Limits.MaxRequestBodySize = 1024 * 1024 * Global.MaxRequestBodySize;
					options.ListenAnyIP(port > IPEndPoint.MinPort && port < IPEndPoint.MaxPort ? port : Global.GetListeningPort(args));
				});
				if (Global.UseIISIntegration)
					builder.WebHost.UseIISIntegration();
			}

			// environment
			Global.NodeID = Extensions.GetNodeID("true".IsEquals(UtilityService.GetAppSetting("Server:NodeID:UseAppPool")) ? $"{Environment.GetEnvironmentVariable("APP_POOL_ID")}:{AppDomain.CurrentDomain.FriendlyName}" : "");
			if (Int32.TryParse(UtilityService.GetAppSetting($"{Global.ServiceName}:ThreadPool:Workers"), out var workers) && workers > 0)
			{
				ThreadPool.GetMaxThreads(out var maxWorkers, out var _);
				if (workers > maxWorkers)
					workers = maxWorkers / 10;
				ThreadPool.SetMinThreads(workers, workers / 10);
			}

			// Router RPC Gate
			Global.RpcGate = new(Int32.TryParse(UtilityService.GetAppSetting($"{Global.ServiceName}:RpcGate:Max"), out var value) && value > 0 ? value : 500, Int32.TryParse(UtilityService.GetAppSetting($"{Global.ServiceName}:RpcGate:Timeout"), out value) && value > 0 ? value : 50);

			// statistics & monitors
			Global.Statistics = new();
			Global.Monitor = "true".IsEquals(UtilityService.GetAppSetting($"{Global.ServiceName}:Monitor"));
			Global.MonitorCache = "true".IsEquals(UtilityService.GetAppSetting($"{Global.ServiceName}:Monitor:Cache", "true"));
			Global.MonitorInterval = Int32.TryParse(UtilityService.GetAppSetting($"{Global.ServiceName}:Monitor:Interval"), out value) && value > 0 ? value : 0;
			Global.MonitorLastTime = DateTime.UtcNow;
			Global.MonitorLastTotalProcessorTime = Process.GetCurrentProcess().TotalProcessorTime;

			// build & run the app host
			using var app = builder.Build();
			configAppSettings(startup, app);
			Global.Cache = app.Services.GetService<ICache>() as Cache;
			app.Run();
		}
#endif

	}

	#region Response-Compression providers
	/// <summary>
	/// ZSTD compression provider.
	/// </summary>
	public class ZstdCompressionProvider : ICompressionProvider
	{
		public string EncodingName => "zstd";

		public bool SupportsFlush => true;

		public Stream CreateStream(Stream stream)
			=> new ZstdSharp.CompressionStream(stream, 10);
	}

	/// <summary>
	/// DEFLATE compression provider.
	/// </summary>
	public class DeflateCompressionProvider : ICompressionProvider
	{
		public string EncodingName => "deflate";

		public bool SupportsFlush => true;

		public Stream CreateStream(Stream stream)
			=> new DeflateStream(stream, CompressionLevel.Optimal, true);
	}
	#endregion

}