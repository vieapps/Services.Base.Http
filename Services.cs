#region Related components
using System;
using System.Threading;
using System.Threading.Tasks;
using System.Collections.Generic;
using System.Diagnostics;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using net.vieapps.Components.Utility;
using net.vieapps.Components.Security;
#endregion

namespace net.vieapps.Services
{
	public static partial class Global
	{
		/// <summary>
		/// Calls a service
		/// </summary>
		/// <param name="context"></param>
		/// <param name="requestInfo">The requesting information</param>
		/// <param name="cancellationToken">The cancellation token</param>
		/// <param name="logger">The local logger</param>
		/// <param name="objectName">The name of object to write into log</param>
		/// <param name="onStart">The action to run when start</param>
		/// <param name="onSuccess">The action to run when success</param>
		/// <param name="onError">The action to run when got an error</param>
		/// <returns>A <see cref="JToken">JSON</see> object that presents the results of the business service</returns>
		public static async Task<JToken> CallServiceAsync(this HttpContext context, RequestInfo requestInfo, CancellationToken cancellationToken = default, ILogger logger = null, string objectName = null, Action<RequestInfo> onStart = null, Action<RequestInfo, JToken> onSuccess = null, Action<RequestInfo, Exception> onError = null)
		{
			Exception exception = null;
			var overallWatch = Stopwatch.StartNew();
			var callingWatch = new Stopwatch();
			var developerID = requestInfo.Session?.DeveloperID ?? context.GetSession(requestInfo.Session?.SessionID, requestInfo.Session?.User)?.DeveloperID;
			var appID = requestInfo.Session?.AppID ?? context.GetSession(requestInfo.Session?.SessionID, requestInfo.Session?.User)?.AppID;
			var isDebugLogEnabled = Global.IsDebugResultsEnabled || requestInfo.ContainsKey("x-logs");
			var jsonFormat = Global.IsDebugLogEnabled ? Formatting.Indented : Formatting.None;

			void writeLog(string log, Exception ex = null)
				=> context.WriteServiceLog(logger ?? Global.Logger, developerID, appID, objectName ?? $"Http.{requestInfo.ServiceName}", new List<string> { log }, ex, Global.ServiceName, ex == null ? LogLevel.Information : LogLevel.Error, requestInfo.CorrelationID, ex == null ? null : $"Request: {requestInfo.ToString(jsonFormat)}");

			try
			{
				// call the service (re-call once when the session was not established or the callee was unregistered/disconnected)
				var json = await requestInfo.CallServiceAsync
				(
					cancellationToken,
					_ =>
					{
						onStart?.Invoke(requestInfo);
						callingWatch.Start();
					},
					(_, result) =>
					{
						callingWatch.Stop();
						onSuccess?.Invoke(requestInfo, result);
					},
					(_, ex) =>
					{
						callingWatch.Stop();
						exception = ex;
						onError?.Invoke(requestInfo, ex);
					},
					// write all logs when debug is enabled, always write the re-call logs
					(log, _) =>
					{
						if (isDebugLogEnabled || log.IsStartsWith("Re-call"))
							writeLog(log);
					},
					jsonFormat
				).ConfigureAwait(false);

				if (!isDebugLogEnabled && callingWatch.Elapsed.TotalMilliseconds > 1200)
					writeLog("Call service successful");

				return json;
			}
			finally
			{
				overallWatch.Stop();
				if (isDebugLogEnabled || overallWatch.Elapsed.TotalSeconds > 2)
					writeLog($"Call service finished in {callingWatch.GetElapsedTimes()} - Overall: {overallWatch.GetElapsedTimes()}", exception);
			}
		}

		/// <summary>
		/// Calls a service
		/// </summary>
		/// <param name="requestInfo">The requesting information</param>
		/// <param name="cancellationToken">The cancellation token</param>
		/// <param name="logger">The local logger</param>
		/// <param name="objectName">The name of object to write into log</param>
		/// <param name="onStart">The action to run when start</param>
		/// <param name="onSuccess">The action to run when success</param>
		/// <param name="onError">The action to run when got an error</param>
		/// <returns></returns>
		public static Task<JToken> CallServiceAsync(RequestInfo requestInfo, CancellationToken cancellationToken = default, ILogger logger = null, string objectName = null, Action<RequestInfo> onStart = null, Action<RequestInfo, JToken> onSuccess = null, Action<RequestInfo, Exception> onError = null)
			=> Global.CallServiceAsync(Global.CurrentHttpContext, requestInfo, cancellationToken, logger, objectName, onStart, onSuccess, onError);

		/// <summary>
		/// Calls a service
		/// </summary>
		/// <param name="context"></param>
		/// <param name="serviceName"></param>
		/// <param name="objectName"></param>
		/// <param name="verb"></param>
		/// <param name="query"></param>
		/// <param name="extra"></param>
		/// <param name="logger">The local logger</param>
		/// <param name="cancellationToken">The cancellation token</param>
		/// <param name="onStart"></param>
		/// <param name="onSuccess"></param>
		/// <param name="onError"></param>
		/// <returns></returns>
		public static Task<JToken> CallServiceAsync(this HttpContext context, string serviceName, string objectName, string verb, Dictionary<string, string> query, Dictionary<string, string> extra = null, ILogger logger = null, CancellationToken cancellationToken = default, Action<RequestInfo> onStart = null, Action<RequestInfo, JToken> onSuccess = null, Action<RequestInfo, Exception> onError = null)
			=> context.CallServiceAsync(new RequestInfo(context.GetSession(UtilityService.NewUUID, context.User?.Identity as UserIdentity), serviceName, objectName, verb, query, null, null, extra, context.GetCorrelationID()), cancellationToken, logger, null, onStart, onSuccess, onError);

		/// <summary>
		/// Calls a service
		/// </summary>
		/// <param name="serviceName"></param>
		/// <param name="objectName"></param>
		/// <param name="verb"></param>
		/// <param name="query"></param>
		/// <param name="extra"></param>
		/// <param name="logger">The local logger</param>
		/// <param name="cancellationToken">The cancellation token</param>
		/// <param name="onStart"></param>
		/// <param name="onSuccess"></param>
		/// <param name="onError"></param>
		/// <returns></returns>
		public static Task<JToken> CallServiceAsync(string serviceName, string objectName, string verb, Dictionary<string, string> query, Dictionary<string, string> extra = null, ILogger logger = null, CancellationToken cancellationToken = default, Action<RequestInfo> onStart = null, Action<RequestInfo, JToken> onSuccess = null, Action<RequestInfo, Exception> onError = null)
			=> Global.CallServiceAsync(Global.CurrentHttpContext, serviceName, objectName, verb, query, extra, logger, cancellationToken, onStart, onSuccess, onError);
	}
}